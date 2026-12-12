//! Every hand-written DDL statement in the crate, in one place.
//!
//! The rule (`docs/database-manual-sql.md` §1) is that the typed toasty path
//! is the default and raw SQL needs a recorded cause. This module is where the
//! DDL half of that list LIVES, so "which indexes exist" is one file rather
//! than a scatter of `ensure` functions. Each statement below carries its cause
//! from `docs/database-manual-sql.md` §2.
//!
//! # Why the tables are not here yet
//!
//! A toasty model's table is emitted by `push_schema` from the model
//! definition, and that emission IS the schema of record until the typed layer
//! is retired (`docs/aegis/specs/2026-10-08-db-adapter-and-migrations-design.md`
//! §6.1, stage S7). Re-writing those `CREATE TABLE` statements by hand here
//! would create a second spelling of the same fact with no reader forcing them
//! to agree, so the v18 migration calls `push_schema` for the tables and this
//! file for everything toasty cannot express. When S7 lands, the tables move
//! here and `push_schema` stops being called.
//!
//! # The raw half
//!
//! Two capability gaps of toasty's `#[index]` (single-column only, no
//! mixed-direction composite) force hand-written `CREATE INDEX`; the rest are
//! derived-state tables and columns on `endpoint_rank` that are deliberately
//! NOT model fields, so adding them costs no schema-tag bump and no wipe.

/// `endpoint_ip`'s covering index: the address-ordered read path
/// (`PageSort::Ip`'s `min(ip_key)` and the IP/CIDR search range).
///
/// Cause C2 — the sort wants `(ip_key, endpoint_id)` together. A field-level
/// `#[index]` is one column; a struct-level `#[index(name = "endpoint_ip_by_key",
/// ip_key, endpoint_id)]` can express this order (it exists at toasty 0.11 and
/// predates 0.10), but the raw statement is kept on purpose: `ensure_raw_ddl`
/// re-applies it on every open, so it heals a database that lost the index,
/// while `push_schema` would create it only at cursor 0. Additive, so it is
/// re-run safely.
pub const ENDPOINT_IP_BY_KEY: &str =
    "CREATE INDEX IF NOT EXISTS endpoint_ip_by_key ON endpoint_ip (ip_key, endpoint_id)";

/// The Test order (decision 16): the default sort, and the one the tab scrolls
/// under.
///
/// Cause C2 — a composite whose last-but-one term is DESCENDING is outside
/// `#[index]`. This index is what makes a page an index scan (~1 ms) instead of
/// a sort over every endpoint (~240 ms). **A NEW NAME, never an edit in place**:
/// `IF NOT EXISTS` makes a changed column list a silent no-op on every database
/// that already has the old index, which would keep serving the new `ORDER BY`
/// and drop the page back to the filesort.
///
/// `endpoint_rank_key_v2` supersedes `endpoint_rank_key` (docs
/// `2026-10-09-stab-bin-design` §6.3): `rank_stab` joins the order terms after
/// `rank_bin`, and `rank_proven` rides LAST as a covering column so the four
/// scopes filter inline on an index scan instead of needing a second index.
pub const ENDPOINT_RANK_KEY_V2: &str = "CREATE INDEX IF NOT EXISTS endpoint_rank_key_v2 ON endpoint_rank(\
     band, rank_bin, rank_stab, rank_weight DESC, rank_domain, rank_sub_domain, rank_addr, \
     endpoint_id, rank_proven)";

/// The v18 index name, retired by `endpoint_rank_key_v2`. Kept as a statement
/// so an existing database drops it instead of carrying a dead index on every
/// rank refresh.
pub const ENDPOINT_RANK_KEY_DROP: &str = "DROP INDEX IF EXISTS endpoint_rank_key";

/// The directional reband sweep seeks `band < 2 AND rank_newest_seen < ?`.
pub const ENDPOINT_RANK_BAND_WINDOW: &str =
    "CREATE INDEX IF NOT EXISTS endpoint_rank_band_window ON endpoint_rank(band, rank_newest_seen)";

/// One-row stamp for the compiled weight tables. A table of opinions that lives
/// in code has no other way to know it is out of date.
pub const RANK_WEIGHT_META: &str = "CREATE TABLE IF NOT EXISTS rank_weight_meta \
     (id INTEGER PRIMARY KEY CHECK (id = 0), weight_version INTEGER NOT NULL, \
      state_version INTEGER NOT NULL DEFAULT 0)";

/// `profile_stats`'s stability ring columns (`stab_mask`, `stab_len`).
///
/// **TYPED, unlike the `endpoint_rank` raw columns.** They are declared on the
/// `ProfileStats` model, because `decode_projected_link` builds a
/// `ProfileStats` from the page projection and the panel renders the ratio from
/// them — a non-model column would have no home in the decoded row. These
/// ALTERs exist only for databases whose `profile_stats` table was created
/// before the fields were declared (`push_schema` runs only at cursor 0, so a
/// declared field never re-creates an existing table).
///
/// `NOT NULL DEFAULT 0` is what makes the column legal for pre-existing rows;
/// `0/0` reads as `stab_bin = STAB_NEUTRAL` (warm-up), which is the correct
/// "no estimate" value.
pub const STAB_ADD_COLUMNS: &[&str] = &[
    "ALTER TABLE profile_stats ADD COLUMN stab_mask INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE profile_stats ADD COLUMN stab_len INTEGER NOT NULL DEFAULT 0",
];

/// `endpoint_rank`'s two RAW columns, added with `ALTER TABLE`.
///
/// Both are deliberately NOT toasty model fields — they are derived columns on
/// a derived table, so declaring them would mean a schema-tag bump and (under
/// the old tag world) a wipe of a large enriched feed. They cannot be part of
/// `CREATE TABLE` for the same reason.
///
/// `ALTER TABLE ... ADD COLUMN` is NOT idempotent: it errors on a column that
/// already exists. There is no `IF NOT EXISTS` form on this engine, so the
/// runner applies these and TOLERATES the duplicate-column error — the same
/// behaviour the pre-migration `ensure_in` had. `rank_weight` is `NOT NULL
/// DEFAULT`, which is what makes the column legal for pre-existing rows (and
/// why a NULL weight in the anchor query would otherwise error).
///
/// The stab columns are a DIFFERENT case: they are typed model fields
/// (`EndpointRank::stab`/`proven`), so the "declaring them would need a bump"
/// rationale above does NOT apply to them — the runner-era truth is that
/// `push_schema` runs only at cursor 0, so a declared field costs no bump and
/// no wipe. They are listed here so an EXISTING table gains them; a fresh file
/// gets them from `CREATE TABLE`.
pub const ENDPOINT_RANK_ADD_COLUMNS: &[&str] = &[
    "ALTER TABLE endpoint_rank ADD COLUMN band INTEGER",
    "ALTER TABLE endpoint_rank ADD COLUMN rank_weight BLOB \
     NOT NULL DEFAULT x'0000000000000000'",
    "ALTER TABLE endpoint_rank ADD COLUMN rank_stab INTEGER NOT NULL DEFAULT 4",
    "ALTER TABLE endpoint_rank ADD COLUMN rank_proven INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE endpoint_rank ADD COLUMN rank_alive INTEGER NOT NULL DEFAULT 0",
];

/// Prefix indexes for the feed search (issue 019).
///
/// The search's `LIKE 'prefix%'` terms ran over the whole rank table on every
/// keystroke. Additive and idempotent, so `ensure_raw_ddl` re-applies them with
/// no cursor bump.
/// The derived-state version lives beside the key-input version, so one
/// open can tell whether `link_state` predates the current law.
pub const RANK_STATE_VERSION_ADD: &str =
    "ALTER TABLE rank_weight_meta ADD COLUMN state_version INTEGER NOT NULL DEFAULT 0";

pub const ENDPOINT_RANK_PREFIX_INDEXES: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS endpoint_rank_domain ON endpoint_rank (rank_domain)",
    "CREATE INDEX IF NOT EXISTS endpoint_rank_sub_domain ON endpoint_rank (rank_sub_domain)",
];

/// Prefix indexes for the SCOPED (Active/Purgatory) feed search (issues
/// 019/127).
///
/// The default tab reads `endpoint_rank_scope`, not `endpoint_rank`, and the
/// search predicate ranges over `rank_domain`/`rank_sub_domain` and the packed
/// `rank_addr`. Without leading-column indexes the OR of ranges is a full scan
/// of the scope table per keystroke (and the footer COUNT repeats it).
/// Additive and idempotent, so `ensure_raw_ddl` applies them on every open and
/// on every DDL generation.
pub const ENDPOINT_RANK_SCOPE_PREFIX_INDEXES: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS endpoint_rank_scope_domain ON endpoint_rank_scope (rank_domain)",
    "CREATE INDEX IF NOT EXISTS endpoint_rank_scope_sub_domain ON endpoint_rank_scope (rank_sub_domain)",
    "CREATE INDEX IF NOT EXISTS endpoint_rank_scope_addr ON endpoint_rank_scope (rank_addr)",
];

/// The error-TTL sweep's seek (issue 127).
///
/// `profile_stats` carried only `(endpoint_id)` and `(last_seen_at)`, so the
/// sweep's `WHERE error IS NOT NULL AND updated_at < ?` scanned the whole table
/// on every profile load. The marked set is small and usually empty, so a
/// PARTIAL index on the scan column is tiny and turns the steady-state case
/// into an index probe.
pub const PROFILE_STATS_ERROR_TTL_INDEX: &str = "CREATE INDEX IF NOT EXISTS profile_stats_error_ttl \
     ON profile_stats (updated_at) WHERE error IS NOT NULL";

/// The name-marker probe's seek (2026-12-12 DB optimization T1).
///
/// `clear_name_markers` fires per `NamesResolved` event; its steady state is
/// "no `error_kind = 'name'` rows" because no writer creates that class any
/// more. A PARTIAL index over the legacy population (tiny, usually empty)
/// turns that probe into an index-only check and keeps the clearing UPDATE
/// off the write path entirely when the set is empty.
pub const PROFILE_STATS_NAME_KIND_INDEX: &str = "CREATE INDEX IF NOT EXISTS profile_stats_name_kind \
     ON profile_stats (endpoint_id) WHERE error_kind = 'name'";

/// Indexes and tables created AFTER the ALTERs above (the covering index names
/// `band`, so it cannot run before the column exists). All idempotent.
pub const V18_AFTER_ALTERS: &[&str] = &[
    ENDPOINT_IP_BY_KEY,
    ENDPOINT_RANK_KEY_V2,
    ENDPOINT_RANK_KEY_DROP,
    ENDPOINT_RANK_BAND_WINDOW,
    RANK_WEIGHT_META,
];

/// **Migration 19** — the latency reshape (spec
/// `2026-10-21-merged-test-pipeline-design` D5, ADR 0016).
///
/// The `Latency` embed was an ENUM: one shared `latency_delay` column plus an
/// exclusive `latency` discriminator, so a row could hold a real delay OR a
/// fast delay, never both. The merged probe produces both in one pass, so
/// the row now carries `latency_real_delay` and `latency_fast_delay`
/// independently, plus the auth flag — and the discriminator is gone.
///
/// The ORDER matters:
///
/// 1. the fast column is added FIRST, and the data step copies a `'fast'`
///    row's delay into it — the v18 shape stored the delay ONCE, in
///    `latency_delay`, and the discriminator said which kind it was;
/// 2. a `'fast'` row's `latency_delay` is CLEARED: it is a TRANSPORT span,
///    not a real measurement, and the new shape keeps the two apart;
/// 3. the RENAME then turns the remaining `latency_delay` (the real rows'
///    delays) into `latency_real_delay`;
/// 4. the DROP goes last — after it, the discriminator's rows are gone and
///    the two delay columns are the whole provenance.
///
/// **These statements are NOT idempotent.** `RENAME COLUMN` and
/// `DROP COLUMN` fail with "no such column" on a second application, and this
/// engine has no `IF NOT EXISTS` form for either. They are safe **only
/// because the migration cursor gates them** — the step runs when
/// `cursor < 19` and the cursor advances in the same transaction. This is why
/// the statements live in the step list (`schema::steps`) and NOT in
/// `ensure_raw_ddl`, which re-runs on every open and has no version to gate
/// on.
pub const V19_LATENCY_RESHAPE: &[&str] = &[
    "ALTER TABLE profile_stats ADD COLUMN latency_fast_delay INTEGER",
    "ALTER TABLE profile_stats ADD COLUMN latency_auth INTEGER",
    // The data step: a 'fast' row's delay is a TRANSPORT span, so it belongs
    // in the fast column. It must run before the discriminator is dropped.
    "UPDATE profile_stats SET latency_fast_delay = latency_delay \
     WHERE latency = 'fast'",
    // ...and the SAME delay leaves the real column: a fast-only row has no
    // real measurement, and the new shape keeps the two apart.
    "UPDATE profile_stats SET latency_delay = NULL WHERE latency = 'fast'",
    "ALTER TABLE profile_stats RENAME COLUMN latency_delay TO latency_real_delay",
    "ALTER TABLE profile_stats DROP COLUMN latency",
];

/// v20: the country ruleset a routing row belongs to (`cn`/`ir`/`ru`).
///
/// Nullable on purpose: rows written before the ruleset model carry `NULL`,
/// and the pane treats them as belonging to whichever country's custom set is
/// active until an edit stamps them.
pub const V20_ROUTING_RULESET: &[&str] = &["ALTER TABLE routing_rules ADD COLUMN ruleset TEXT"];

/// v21: the credential purge reason (spec `2026-09-17-purge-reason-design.md`,
/// amendment 2026-11-18 D8/D9).
///
/// SQLite cannot widen a `CHECK` in place, so the table is rebuilt: the new
/// shape (8-value `purge_reason` CHECK, `error_kind` CHECK and composite PK
/// unchanged) is created under a temporary name, the rows are copied by an
/// explicit column list, the old table is dropped, the new one renamed, and
/// the two secondary indexes are recreated under the names `push_schema`
/// emits. PK values are copied verbatim — no re-key, no row loss.
///
/// The non-idempotence is safe because the cursor gates the step (see
/// `steps.rs`).
pub const V21_CREDENTIAL_PURGE: &[&str] = &[
    "CREATE TABLE profile_stats_v21 (\"protocol_id\" BIGINT NOT NULL, \"endpoint_id\" BIGINT NOT NULL, \"last_used_at\" BIGINT, \"last_seen_at\" BIGINT NOT NULL, \"latency_real_delay\" INTEGER, \"latency_fast_delay\" INTEGER, \"latency_ip\" TEXT, \"latency_auth\" BIGINT, \"speed_bps\" BIGINT, \"error\" BOOLEAN, \"error_kind\" TEXT CHECK (\"error_kind\" IN ('real', 'fast', 'name')), \"error_text\" TEXT, \"purge_reason\" TEXT CHECK (\"purge_reason\" IN ('reality_fallback', 'certificate_mismatch', 'certificate_expired', 'not_tls', 'config_invalid', 'transport_rejected', 'origin_unreachable', 'credential_rejected')), \"stab_mask\" BIGINT NOT NULL, \"stab_len\" BIGINT NOT NULL, \"traffic_today_up\" BIGINT NOT NULL, \"traffic_today_down\" BIGINT NOT NULL, \"traffic_total_up\" BIGINT NOT NULL, \"traffic_total_down\" BIGINT NOT NULL, \"created_at\" BIGINT NOT NULL, \"updated_at\" BIGINT NOT NULL, \"version\" INTEGER NOT NULL, PRIMARY KEY (\"protocol_id\", \"endpoint_id\"))",
    "INSERT INTO profile_stats_v21 (\"protocol_id\", \"endpoint_id\", \"last_used_at\", \"last_seen_at\", \"latency_real_delay\", \"latency_fast_delay\", \"latency_ip\", \"latency_auth\", \"speed_bps\", \"error\", \"error_kind\", \"error_text\", \"purge_reason\", \"stab_mask\", \"stab_len\", \"traffic_today_up\", \"traffic_today_down\", \"traffic_total_up\", \"traffic_total_down\", \"created_at\", \"updated_at\", \"version\") SELECT \"protocol_id\", \"endpoint_id\", \"last_used_at\", \"last_seen_at\", \"latency_real_delay\", \"latency_fast_delay\", \"latency_ip\", \"latency_auth\", \"speed_bps\", \"error\", \"error_kind\", \"error_text\", \"purge_reason\", \"stab_mask\", \"stab_len\", \"traffic_today_up\", \"traffic_today_down\", \"traffic_total_up\", \"traffic_total_down\", \"created_at\", \"updated_at\", \"version\" FROM profile_stats",
    "DROP TABLE profile_stats",
    "ALTER TABLE profile_stats_v21 RENAME TO profile_stats",
    "CREATE INDEX \"index_profile_stats_by_endpoint_id\" ON \"profile_stats\" (\"endpoint_id\")",
    "CREATE INDEX \"index_profile_stats_by_last_seen_at\" ON \"profile_stats\" (\"last_seen_at\")",
];

/// v22: the failure stage × cause pair (spec `2026-11-19-probe-truth-and-ingest-boundary`,
/// S1).
///
/// SQLite cannot add a CHECK in place, so the table is rebuilt exactly as v21
/// rebuilt it: explicit column copy, indexes recreated under the names
/// `push_schema` emits. The two new columns sit AFTER `error_text` (the embed's
/// own order) and are nullable TOGETHER (the pair CHECK), so every pre-22 row
/// migrates as "class unknown" instead of a guess.
///
/// The non-idempotence is safe because the cursor gates the step.
pub const V22_STAGE_CAUSE: &[&str] = &[
    "CREATE TABLE profile_stats_v22 (\"protocol_id\" BIGINT NOT NULL, \"endpoint_id\" BIGINT NOT NULL, \"last_used_at\" BIGINT, \"last_seen_at\" BIGINT NOT NULL, \"latency_real_delay\" INTEGER, \"latency_fast_delay\" INTEGER, \"latency_ip\" TEXT, \"latency_auth\" BIGINT, \"speed_bps\" BIGINT, \"error\" BOOLEAN, \"error_kind\" TEXT CHECK (\"error_kind\" IN ('real', 'fast', 'name')), \"error_text\" TEXT, \"error_stage\" TEXT, \"error_cause\" TEXT, \"purge_reason\" TEXT CHECK (\"purge_reason\" IN ('reality_fallback', 'certificate_mismatch', 'certificate_expired', 'not_tls', 'config_invalid', 'transport_rejected', 'origin_unreachable', 'credential_rejected')), \"stab_mask\" BIGINT NOT NULL, \"stab_len\" BIGINT NOT NULL, \"traffic_today_up\" BIGINT NOT NULL, \"traffic_today_down\" BIGINT NOT NULL, \"traffic_total_up\" BIGINT NOT NULL, \"traffic_total_down\" BIGINT NOT NULL, \"created_at\" BIGINT NOT NULL, \"updated_at\" BIGINT NOT NULL, \"version\" INTEGER NOT NULL, PRIMARY KEY (\"protocol_id\", \"endpoint_id\"), CHECK ((\"error_stage\" IS NULL) = (\"error_cause\" IS NULL)))",
    "INSERT INTO profile_stats_v22 (\"protocol_id\", \"endpoint_id\", \"last_used_at\", \"last_seen_at\", \"latency_real_delay\", \"latency_fast_delay\", \"latency_ip\", \"latency_auth\", \"speed_bps\", \"error\", \"error_kind\", \"error_text\", \"error_stage\", \"error_cause\", \"purge_reason\", \"stab_mask\", \"stab_len\", \"traffic_today_up\", \"traffic_today_down\", \"traffic_total_up\", \"traffic_total_down\", \"created_at\", \"updated_at\", \"version\") SELECT \"protocol_id\", \"endpoint_id\", \"last_used_at\", \"last_seen_at\", \"latency_real_delay\", \"latency_fast_delay\", \"latency_ip\", \"latency_auth\", \"speed_bps\", \"error\", \"error_kind\", \"error_text\", NULL, NULL, \"purge_reason\", \"stab_mask\", \"stab_len\", \"traffic_today_up\", \"traffic_today_down\", \"traffic_total_up\", \"traffic_total_down\", \"created_at\", \"updated_at\", \"version\" FROM profile_stats",
    "DROP TABLE profile_stats",
    "ALTER TABLE profile_stats_v22 RENAME TO profile_stats",
    "CREATE INDEX \"index_profile_stats_by_endpoint_id\" ON \"profile_stats\" (\"endpoint_id\")",
    "CREATE INDEX \"index_profile_stats_by_last_seen_at\" ON \"profile_stats\" (\"last_seen_at\")",
];

/// v23: DNS sources, resolvers, links, and the pool knobs (spec
/// `2026-11-20-dns-resolvers`, D14).
///
/// Additive: three tables and two nullable `dns_settings` columns. The cursor
/// gates the step; the indexes live in [`V23_DNS_INDEXES`] because
/// `push_schema` does not emit a composite/unique index for a non-key field.
pub const V23_DNS_SOURCES: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS dns_sources (\"id\" TEXT NOT NULL PRIMARY KEY, \"name\" TEXT, \"url\" TEXT NOT NULL, \"enabled\" BOOLEAN NOT NULL, \"user_agent\" TEXT, \"sort_order\" INTEGER, \"last_refreshed\" BIGINT, \"status\" TEXT, \"error_message\" TEXT, \"refresh_interval\" BIGINT)",
    "CREATE TABLE IF NOT EXISTS dns_resolvers (\"stamp\" TEXT NOT NULL PRIMARY KEY, \"protocol\" TEXT NOT NULL, \"host\" TEXT NOT NULL, \"port\" BIGINT NOT NULL, \"latency_ms\" BIGINT, \"status\" TEXT NOT NULL, \"error\" TEXT, \"checked_at\" BIGINT, \"enabled\" BOOLEAN NOT NULL)",
    "CREATE TABLE IF NOT EXISTS dns_source_resolvers (\"source_id\" TEXT NOT NULL, \"stamp\" TEXT NOT NULL, PRIMARY KEY (\"source_id\", \"stamp\"))",
];

/// Schema 24: link-level domain. `link_state` is derived but keeps its rows;
/// `endpoint_state` and the scope rank are derived caches and are recreated.
pub const V24_LINK_DOMAIN: &[&str] = &[
    "DROP TRIGGER IF EXISTS link_state_profile_delete",
    "DROP TABLE IF EXISTS link_state",
    "CREATE TABLE link_state (protocol_id BIGINT NOT NULL, endpoint_id BIGINT NOT NULL, state INTEGER NOT NULL, purged BOOLEAN NOT NULL, domain INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (protocol_id, endpoint_id))",
    "DROP TABLE IF EXISTS endpoint_state",
    "DROP TABLE IF EXISTS endpoint_rank_scope",
    "DELETE FROM rank_weight_meta",
];

/// v25: the first real foreign keys (issues 020 + 068).
///
/// `endpoint_ip`, `endpoint_groups` and `profile_stats` are rebuilt with
/// `REFERENCES endpoints(id) ON DELETE CASCADE`. Before v25 the schema declared
/// no `REFERENCES` at all, so `PRAGMA foreign_keys = ON` was inert and three of
/// the four endpoint-delete paths could leave a child row pointing at a row
/// that no longer existed — silently, forever.
///
/// # Why a rebuild
///
/// `SQLite` cannot add a table constraint in place. Each table is created under
/// a temporary name with the SAME column list `push_schema` emits (so a fresh
/// and a migrated file converge on one shape), copied by explicit column list,
/// swapped in, and its indexes recreated under the names `push_schema` emits.
///
/// # Why the sweeps
///
/// A child row whose parent is already gone would make the copy — and every
/// later write — fail the constraint. The sweeps run FIRST, in this order:
/// `profile_stats` before `link_state` (the state sweep anti-joins links), then
/// `endpoint_ip`, then `endpoint_groups`. `link_state` itself gets no foreign
/// key: it is a derived cache whose own sweep and trigger own its lifetime.
///
/// # Why they are safe to re-run
///
/// The rebuild statements are NOT idempotent (`CREATE TABLE`/`RENAME` fail on a
/// second run), so they are gated twice: the v25 migration step applies them to
/// a file below 25, and `schema::ensure_foreign_keys` applies them to a file
/// whose `PRAGMA foreign_key_list` lacks the constraint (the fresh-`push_schema`
/// path, where cursor 0 skips the steps). See `steps.rs`.
pub const V25_ORPHAN_SWEEPS: &[&str] = &[
    "DELETE FROM profile_stats WHERE NOT EXISTS \
     (SELECT 1 FROM endpoints e WHERE e.id = profile_stats.endpoint_id)",
    "DELETE FROM link_state WHERE NOT EXISTS \
     (SELECT 1 FROM profile_stats ps WHERE ps.protocol_id = link_state.protocol_id \
      AND ps.endpoint_id = link_state.endpoint_id)",
    "DELETE FROM endpoint_ip WHERE NOT EXISTS \
     (SELECT 1 FROM endpoints e WHERE e.id = endpoint_ip.endpoint_id)",
    "DELETE FROM endpoint_groups WHERE NOT EXISTS \
     (SELECT 1 FROM endpoints e WHERE e.id = endpoint_groups.endpoint_id)",
];

/// `profile_stats` rebuilt with its endpoint foreign key.
///
/// The column list is `push_schema`'s (a fresh file and a migrated one must end
/// up identical), and the pair invariant stays enforced by [`PAIR_GUARD`],
/// which `ensure_raw_ddl` recreates after the rebuild drops the old table's
/// triggers.
pub const V25_PROFILE_STATS_FK: &[&str] = &[
    // The v22 shape (no vocabulary CHECK on the stage/cause columns) plus the
    // FK: a migrated file must never reject a row the old schema accepted.
    // The pair invariant is the table CHECK AND `PAIR_GUARD`'s triggers.
    "CREATE TABLE profile_stats_v25 (\"protocol_id\" BIGINT NOT NULL, \"endpoint_id\" BIGINT NOT NULL, \"last_used_at\" BIGINT, \"last_seen_at\" BIGINT NOT NULL, \"latency_real_delay\" INTEGER, \"latency_fast_delay\" INTEGER, \"latency_ip\" TEXT, \"latency_auth\" BIGINT, \"speed_bps\" BIGINT, \"error\" BOOLEAN, \"error_kind\" TEXT CHECK (\"error_kind\" IN ('real', 'fast', 'name')), \"error_text\" TEXT, \"error_stage\" TEXT, \"error_cause\" TEXT, \"purge_reason\" TEXT CHECK (\"purge_reason\" IN ('reality_fallback', 'certificate_mismatch', 'certificate_expired', 'not_tls', 'config_invalid', 'transport_rejected', 'origin_unreachable', 'credential_rejected')), \"stab_mask\" BIGINT NOT NULL, \"stab_len\" BIGINT NOT NULL, \"traffic_today_up\" BIGINT NOT NULL, \"traffic_today_down\" BIGINT NOT NULL, \"traffic_total_up\" BIGINT NOT NULL, \"traffic_total_down\" BIGINT NOT NULL, \"created_at\" BIGINT NOT NULL, \"updated_at\" BIGINT NOT NULL, \"version\" INTEGER NOT NULL, PRIMARY KEY (\"protocol_id\", \"endpoint_id\"), CHECK ((\"error_stage\" IS NULL) = (\"error_cause\" IS NULL)), FOREIGN KEY (\"endpoint_id\") REFERENCES endpoints(id) ON DELETE CASCADE)",
    "INSERT INTO profile_stats_v25 (\"protocol_id\", \"endpoint_id\", \"last_used_at\", \"last_seen_at\", \"latency_real_delay\", \"latency_fast_delay\", \"latency_ip\", \"latency_auth\", \"speed_bps\", \"error\", \"error_kind\", \"error_text\", \"error_stage\", \"error_cause\", \"purge_reason\", \"stab_mask\", \"stab_len\", \"traffic_today_up\", \"traffic_today_down\", \"traffic_total_up\", \"traffic_total_down\", \"created_at\", \"updated_at\", \"version\") SELECT \"protocol_id\", \"endpoint_id\", \"last_used_at\", \"last_seen_at\", \"latency_real_delay\", \"latency_fast_delay\", \"latency_ip\", \"latency_auth\", \"speed_bps\", \"error\", \"error_kind\", \"error_text\", \"error_stage\", \"error_cause\", \"purge_reason\", \"stab_mask\", \"stab_len\", \"traffic_today_up\", \"traffic_today_down\", \"traffic_total_up\", \"traffic_total_down\", \"created_at\", \"updated_at\", \"version\" FROM profile_stats",
    "DROP TABLE profile_stats",
    "ALTER TABLE profile_stats_v25 RENAME TO profile_stats",
    "CREATE INDEX \"index_profile_stats_by_endpoint_id\" ON \"profile_stats\" (\"endpoint_id\")",
    "CREATE INDEX \"index_profile_stats_by_last_seen_at\" ON \"profile_stats\" (\"last_seen_at\")",
];

/// `endpoint_ip` rebuilt with its endpoint foreign key; the raw
/// [`ENDPOINT_IP_BY_KEY`] index is recreated with it.
pub const V25_ENDPOINT_IP_FK: &[&str] = &[
    "CREATE TABLE endpoint_ip_v25 (\"endpoint_id\" BIGINT NOT NULL, \"ip_key\" BLOB NOT NULL, \"country\" TEXT, PRIMARY KEY (\"endpoint_id\", \"ip_key\"), FOREIGN KEY (\"endpoint_id\") REFERENCES endpoints(id) ON DELETE CASCADE)",
    "INSERT INTO endpoint_ip_v25 (\"endpoint_id\", \"ip_key\", \"country\") SELECT \"endpoint_id\", \"ip_key\", \"country\" FROM endpoint_ip",
    "DROP TABLE endpoint_ip",
    "ALTER TABLE endpoint_ip_v25 RENAME TO endpoint_ip",
    "CREATE INDEX \"endpoint_ip_by_key\" ON \"endpoint_ip\" (\"ip_key\", \"endpoint_id\")",
];

/// `endpoint_groups` rebuilt with its endpoint foreign key; the group-id index
/// is recreated with it.
///
/// `group_id` deliberately gets NO constraint: the import writes memberships
/// for a group the caller is about to create, and the orphan it could leave is
/// a dangling label, not a resurrected endpoint.
pub const V25_ENDPOINT_GROUPS_FK: &[&str] = &[
    "CREATE TABLE endpoint_groups_v25 (\"endpoint_id\" BIGINT NOT NULL, \"group_id\" TEXT NOT NULL, \"last_seen_at\" BIGINT NOT NULL, \"sort_order\" INTEGER, PRIMARY KEY (\"endpoint_id\", \"group_id\"), FOREIGN KEY (\"endpoint_id\") REFERENCES endpoints(id) ON DELETE CASCADE)",
    "INSERT INTO endpoint_groups_v25 (\"endpoint_id\", \"group_id\", \"last_seen_at\", \"sort_order\") SELECT \"endpoint_id\", \"group_id\", \"last_seen_at\", \"sort_order\" FROM endpoint_groups",
    "DROP TABLE endpoint_groups",
    "ALTER TABLE endpoint_groups_v25 RENAME TO endpoint_groups",
    "CREATE INDEX \"index_endpoint_groups_by_group_id\" ON \"endpoint_groups\" (\"group_id\")",
];

/// The v25 rebuilds, keyed by the table whose `PRAGMA foreign_key_list` gates
/// them. Order matches [`V25_ORPHAN_SWEEPS`].
pub const V25_FK_REBUILDS: &[(&str, &[&str])] = &[
    ("profile_stats", V25_PROFILE_STATS_FK),
    ("endpoint_ip", V25_ENDPOINT_IP_FK),
    ("endpoint_groups", V25_ENDPOINT_GROUPS_FK),
];

/// The two `dns_settings` columns, added through `ensure_raw_ddl`'s
/// duplicate-column tolerance (the `STAB_ADD_COLUMNS` rule).
///
/// A file stamped older that already carries them (a test fixture, or a
/// half-applied open) must not fail the migration.
pub const V23_DNS_ADD_COLUMNS: &[&str] = &[
    "ALTER TABLE dns_settings ADD COLUMN \"resolver_pool_size\" BIGINT",
    "ALTER TABLE dns_settings ADD COLUMN \"resolver_test_domain\" TEXT",
];

/// Indexes v23 needs on both a migrated and a fresh file. Idempotent; run by
/// `ensure_raw_ddl` after every migrate (and on every open).
pub const V23_DNS_INDEXES: &[&str] = &[
    "CREATE UNIQUE INDEX IF NOT EXISTS \"index_dns_sources_by_url\" ON \"dns_sources\" (\"url\")",
    "CREATE INDEX IF NOT EXISTS \"index_dns_resolvers_pool\" ON \"dns_resolvers\" (\"enabled\", \"status\", \"latency_ms\")",
    "CREATE INDEX IF NOT EXISTS \"index_dns_source_resolvers_by_stamp\" ON \"dns_source_resolvers\" (\"stamp\")",
];

/// The stage × cause pair invariant for a FRESH database.
///
/// A migrated file gets it from [`V22_STAGE_CAUSE`]'s table CHECK; `push_schema`
/// emits only what the model declares and the model cannot declare a table
/// constraint, so a fresh install would otherwise accept a half pair at the
/// same `SCHEMA_VERSION`. Two triggers, idempotent, run by `ensure_raw_ddl`
/// on every open — a file that already has the CHECK pays one no-op each.
pub const PAIR_GUARD: &[&str] = &[
    "CREATE TRIGGER IF NOT EXISTS profile_stats_pair_ins BEFORE INSERT ON profile_stats \
     WHEN (NEW.error_stage IS NULL) <> (NEW.error_cause IS NULL) \
     BEGIN SELECT RAISE(ABORT, 'error_stage and error_cause must be set together'); END",
    "CREATE TRIGGER IF NOT EXISTS profile_stats_pair_upd BEFORE UPDATE ON profile_stats \
     WHEN (NEW.error_stage IS NULL) <> (NEW.error_cause IS NULL) \
     BEGIN SELECT RAISE(ABORT, 'error_stage and error_cause must be set together'); END",
];

/// `protocols.testability` and its append-only reason code (spec
/// `2026-12-07-link-state-machine-design` D14).
///
/// Additive columns, not a cursor step: a fresh `push_schema` file gets them
/// from the model, and an existing file gains them here with the
/// duplicate-column tolerance. `Unknown` (2) is the safe default: a row is not
/// `Untestable` until the capability pass says so.
pub const PROTOCOL_TESTABILITY_ADD_COLUMNS: &[&str] = &[
    "ALTER TABLE protocols ADD COLUMN testability INTEGER NOT NULL DEFAULT 2",
    "ALTER TABLE protocols ADD COLUMN reason_code INTEGER",
];

/// The derived link lifecycle state (D11). A toasty model owns fresh files;
/// this idempotent statement heals an older file without a cursor bump.
pub const LINK_STATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS link_state \
     (protocol_id BIGINT NOT NULL, endpoint_id BIGINT NOT NULL, \
      state INTEGER NOT NULL, purged BOOLEAN NOT NULL, \
      domain INTEGER NOT NULL DEFAULT 0, \
      PRIMARY KEY (protocol_id, endpoint_id))";

/// The page/batch `EXISTS` index. One composite serves both endpoint
/// selection and state filtering.
pub const LINK_STATE_INDEX: &str = "CREATE INDEX IF NOT EXISTS link_state_scope \
     ON link_state (endpoint_id, state, purged)";

/// A `profile_stats` delete removes its derived state. Created after both
/// tables exist; `INSERT OR REPLACE` fires it, so writers use
/// `ON CONFLICT DO UPDATE`.
pub const LINK_STATE_DELETE_TRIGGER: &str = "CREATE TRIGGER IF NOT EXISTS link_state_profile_delete \
     AFTER DELETE ON profile_stats FOR EACH ROW BEGIN \
       DELETE FROM link_state WHERE protocol_id = OLD.protocol_id \
         AND endpoint_id = OLD.endpoint_id; \
     END";

/// Orphan sweep: a state row whose link is gone is never a displayed fact.
pub const LINK_STATE_ORPHAN_SWEEP: &str = "DELETE FROM link_state \
     WHERE NOT EXISTS (SELECT 1 FROM profile_stats ps \
       WHERE ps.protocol_id = link_state.protocol_id \
         AND ps.endpoint_id = link_state.endpoint_id)";

/// Endpoint-level state summary for the page predicate.
///
/// Derived from `link_state`; one row per endpoint. The page joins this table
/// instead of running an `EXISTS` over every link, which cost 37–45 ms on a
/// 171k-link feed. Rebuildable; never exported.
pub const ENDPOINT_STATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS endpoint_state \
     (endpoint_id BIGINT PRIMARY KEY, active_mask INTEGER NOT NULL, \
      purgatory_mask INTEGER NOT NULL)";
// `active_mask` = states of Active-domain links; `purgatory_mask` = states of
// Purgatory-domain links. `All` is their OR.

/// Per-domain endpoint ordering keys. `endpoint_rank` remains the All rank;
/// this table holds the Active and Purgatory subsets (one row each at most).
pub const ENDPOINT_RANK_SCOPE_TABLE: &str = "CREATE TABLE IF NOT EXISTS endpoint_rank_scope \
     (endpoint_id BIGINT NOT NULL, domain INTEGER NOT NULL, band INTEGER NOT NULL, \
      rank_bin INTEGER NOT NULL, rank_stab INTEGER NOT NULL, rank_weight BLOB NOT NULL, \
      rank_domain TEXT NOT NULL, rank_sub_domain TEXT NOT NULL, rank_addr BLOB NOT NULL, \
      rank_newest_seen INTEGER NOT NULL, rank_alive INTEGER NOT NULL, \
      rank_proven INTEGER NOT NULL, PRIMARY KEY (endpoint_id, domain))";
pub const ENDPOINT_RANK_SCOPE_KEY: &str = "CREATE INDEX IF NOT EXISTS endpoint_rank_scope_key \
     ON endpoint_rank_scope (domain, band, rank_bin, rank_stab, rank_weight DESC, \
       rank_domain, rank_sub_domain, rank_addr, endpoint_id, rank_proven)";
pub const ENDPOINT_RANK_SCOPE_WINDOW: &str = "CREATE INDEX IF NOT EXISTS endpoint_rank_scope_window \
     ON endpoint_rank_scope (domain, band, rank_newest_seen)";

/// Remove summaries whose endpoint has no links.
pub const ENDPOINT_STATE_ORPHAN_SWEEP: &str = "DELETE FROM endpoint_state \
     WHERE NOT EXISTS (SELECT 1 FROM profile_stats ps \
       WHERE ps.endpoint_id = endpoint_state.endpoint_id)";
