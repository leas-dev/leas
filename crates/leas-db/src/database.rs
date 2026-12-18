use std::io::Read;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use toasty::Executor;
use toasty::stmt::IntoStatement;
use toasty_core::driver::operation::{TransactionMode, TypedValue};
use toasty_core::schema::db;
use toasty_core::stmt::Value;

use crate::error::{DatabaseError, Result};
use crate::models_toasty::{
    AppMeta, DnsResolver, DnsSetting, DnsSource, DnsSourceResolver, Endpoint, EndpointGroup,
    EndpointId, EndpointIp, EndpointRank, EndpointRow, Group, GroupStatus, Latency, ProfileStats,
    Protocol, ProtocolId, ResolverStatus, RouteProbes, RoutingRule, TrafficStats, now_epoch,
};
use crate::retry_on_busy;
use rapidhash::{HashMapExt as _, RapidHashMap};

/// One parsed resolver, as a source refresh writes it. The app converts a
/// `leas_dns::Candidate` into this shape — `leas-db` does not depend on the DNS
/// transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCandidateRow {
    pub stamp: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
}

// ── Database handle ─────────────────────────────────────────────────────

// Tag for databases created by this 7-table schema. toasty 0.9's
// push_schema emits CREATE TABLE without IF NOT EXISTS, so it can
// only run on a database that has no tables yet; the tag lets reopen
// skip it. Any other tag is a pre-T8 9-table database (incompatible
// with the typed models) and is recreated from scratch.
//
// 7 = per-kind binary identity (`Protocol.id = uid`, see
// `leas-proto::proto_spec::identity`). v6 rows carry uids hashed
// from canonical JSON, which are unrelated to the new values, so
// reusing a v6 file would re-key every protocol into a duplicate row
// and orphan its links. The bump WIPES the file by design.
//
// 8 = `endpoint_rank` (ADR 0003) as a first-class table. This project
// is pre-alpha, so a new table arrives by the same wipe rather than by
// migration machinery: a v7 file is discarded and rebuilt with the
// table present. The stored keys are derived state — a feed is
// re-imported, and the keys rebuild from its links.
//
// 9 = the durable-facts pass: `profile_stats` loses `task_id` /
// `task_queue` (the scheduler's state is runtime-only — an id is only
// meaningful inside the process that allocated it), the timestamps
// become epoch seconds, `protocols.cred_hash` and `endpoints.parent_id`
// go (both derivable: the uid is recomputed from the config, a DNS
// endpoint's resolutions live in `resolved_as`), and the two indexes
// the purge / failed-sweep predicates need are added. Same contract as
// every bump: a v8 file is WIPED, never migrated.
//
// 10 = resolved addresses become a table: the JSON-array
// `endpoints.resolved_as` column is replaced by `endpoint_ip`, one row
// per address with a sortable key. A v9 file is WIPED (the addresses it
// holds cannot be moved: the old column is gone, and the enrichment
// pipeline re-resolves on the next pass).
//
// 11 = `endpoint_ip` carries the address's ISO-3166 country, written
// once by the mmdb lookup, so a later launch renders the flag without
// the database. A v10 file is WIPED (a column cannot be added to a
// pushed table here; the countries are re-derived on the next pass).
//
// 12 = `profile_stats.purge_reason` (spec 2026-09-17-purge-reason):
// the typed, permanent verdict a real probe's evidence writes and only
// a data-carrying success clears. A v11 file is WIPED (a column cannot
// be added to a pushed table here; the verdicts are re-derived by the
// next Real run, and the reference classification is kept beside the
// dataset copy the design spec names).
//
// 14 = the SIP003 plugin field became a typed, lossless `PluginSpec`.
// No COLUMN changes — the JSON column carries the new shape — but the
// identity format changed with it (`IDENTITY_VERSION` 1 → 2), so every
// stored uid re-keys. A v13 file would still open and every row would
// simply be a stale uid with no config behind it, so the file is wiped
// for the clean re-import. The user accepted the wipe (pre-alpha,
// 2026-09-30).
//
// 15 = the DB-rewamp column drops + identity re-key: `protocols`
// loses `transport_data`/`security_data`, `profile_stats` loses
// `core_type`/`config_type` and `endpoint_rank` loses `rank_config`,
// and `IDENTITY_VERSION` 2 → 3 (the `config_type` term left the
// identity). A v14 file keeps the dropped columns as NOT NULL while the
// model no longer has them — every import INSERT would fail — so the
// file is wiped for the clean re-import. Subsequent rewamp slices
// (the host/identity model, the binned law) bump again.
//
// 16 = `app_meta(key, value)` as a typed model (PSL stamp).
//
// 17 = `endpoint_rank` reshaped to the BINNED law (db-rewamp D11): `rank_bin`/
// `rank_domain`/`rank_sub_domain`/`rank_addr` replace `rank_dns`/`rank_tier`/
// `rank_latency`/`rank_seen`/`rank_protocol`/`rank_display_seen`/`rank_speed`/
// `rank_traffic`; one covering index `endpoint_rank_key`.
//
// 18 = `endpoints.host`/`host_type` dropped (db-rewamp D2/D10): the identity
// input is the derived `(domain, sub_domain)` split, and every address lives in
// `endpoint_ip` (an IP-literal endpoint's dial target has no other home).
//
// 19 = the latency row carries TWO delays and an auth flag (spec
// `2026-10-21-merged-test-pipeline-design` D4/D5, ADR 0016): the `Latency`
// embed became a struct, so `latency_delay` is split into
// `latency_real_delay` (the full probe's span) and `latency_fast_delay` (the
// transport span), `latency_auth` was added, and the `latency` discriminator
// was DROPPED — a row's provenance is now carried by which delay column is
// populated. This is the crate's FIRST real migration step: a version-18
// database migrates in place, and only an unknown cursor still wipes.
//
// 20 = `routing_rules.ruleset` (country ruleset, spec
// `2026-11-11-country-rulesets-design` D3): nullable, so a pre-ruleset row
// stays readable and is treated as custom under every country.
//
// 21 = `PurgeReason::CredentialRejected`: SQLite cannot widen a CHECK in
// place, so the step rebuilds `profile_stats` (spec `2026-09-17-purge-reason`
// amendment, D8/D9).
//
// 25 = the first real foreign keys (issues 020 + 068): `endpoint_ip`,
// `endpoint_groups` and `profile_stats` reference `endpoints(id)` with
// `ON DELETE CASCADE`, so a delete can no longer be outrun by a child write.
pub const SCHEMA_VERSION: i64 = 25;

/// One resolved address of an endpoint, with the ISO-3166 alpha-2 country the
/// geo step wrote (`None` until it does).
///
/// A named alias because the signature appears in three places and the tuple
/// spelling is unreadable inline.
pub type ResolvedAddress = (std::net::IpAddr, Option<String>);

pub struct Database {
    db: toasty::Db,
    concurrent_writes: bool,
    path: Option<PathBuf>,
    export_lock: Arc<tokio::sync::Mutex<()>>,
    /// A LONG-LIVED direct turso connection (db-rewamp T13), created ONCE at
    /// open and used for the page's id+count reads, which bypass toasty's
    /// execution layer (~108 ms → ~1 ms on the 74k feed). `None` for an
    /// in-memory database, where the toasty path is used. The export reader
    /// opens its own per-call connection instead: it is a one-off.
    pub(crate) direct: Option<Arc<tokio::sync::Mutex<turso::Connection>>>,
    /// Dirty endpoints whose ordering keys need refresh before page loads.
    /// Allows concurrent write transactions to omit in-tx rank refresh.
    pub(crate) dirty_ranks: Arc<dashmap::DashSet<EndpointId>>,
    /// One writer at a time. Turso/SQLite allows a single writer per file;
    /// serializing admission here turns lock contention into queueing and makes
    /// `BEGIN IMMEDIATE` safe without retry storms.
    write_gate: tokio::sync::Mutex<()>,
    /// Epoch milliseconds of the last write-gate acquisition (idle checkpoint).
    last_write_ms: std::sync::atomic::AtomicU64,
}

/// Which mutable column groups a [`LinkPatch`] writes.
///
/// The groups exist so the two independent writers of a `profile_stats` row —
/// ping results and the scheduler gate — cannot clobber each other's columns
/// when their patches coalesce in the same flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkGroups(u8);

impl LinkGroups {
    /// `latency` + `speed_bps` + `error` (ping results, error TTL sweeps).
    pub const RESULT: Self = Self(0b001);
    /// `purge_reason` (the real probe's verdict).
    ///
    /// Its own bit, not part of RESULT: [`link_patch_conflict_sql`] writes a
    /// FIXED column set from each patch's *snapshot*, so riding RESULT would
    /// let a phase-1 fast half — whose snapshot is the plan-time row — rewrite
    /// a verdict it never classified. That is the clobber shape these groups
    /// exist to prevent (ADR 0002), and the classifier is the only producer.
    pub const PURGE: Self = Self(0b010);
    /// `traffic_*` (the gRPC stats poller).
    pub const TRAFFIC: Self = Self(0b100);
    /// `stab_mask` + `stab_len` (the stability ring, spec
    /// `2026-10-09-stab-bin-design`).
    ///
    /// Its own bit for the same reason as [`Self::PURGE`]:
    /// [`link_patch_conflict_sql`] writes a fixed column set from each patch's
    /// snapshot, so riding RESULT would let a fast-only result — whose snapshot
    /// never sampled the ring — rewrite the counters. Only the producers that
    /// actually append a sample set this bit.
    pub const STAB: Self = Self(0b1000);
    /// `last_seen_at` (the approval stamp of a data-carrying success).
    ///
    /// Its own bit for the same reason as [`Self::PURGE`]: the fixed-column-set
    /// rule, so a fast half staging a plan-time snapshot cannot rewrite the
    /// stamp. The write is monotone (`MAX`), because the import writer also
    /// owns this column and both values mean "seen recently".
    pub const SEEN: Self = Self(0b1_0000);
    /// Every group.
    ///
    /// Every group can change a STORED ORDERING KEY — the rank columns derive
    /// from a link's `error`/`latency`/`last_seen_at`/`speed_bps`/`traffic`/
    /// `purge_reason`/`stab_mask`/`stab_len` — so every patch refreshes its
    /// endpoint's keys. (The scheduler's task state used to be a third group;
    /// it is runtime-only now and never reaches this table.)
    pub const ALL: Self = Self(0b1_1111);

    /// Whether `other`'s groups are all present in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any group is shared.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// OR of two groups.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// One row's pending write: the mutable state plus the groups that changed.
#[derive(Debug, Clone)]
pub struct LinkPatch {
    /// Row identity and the new values of the patched groups.
    pub link: ProfileStats,
    /// Groups to write; unset groups keep their persisted values.
    pub groups: LinkGroups,
}

// ── Constructors ────────────────────────────────────────────────────────
const CONCURRENT_WRITES_ENV: &str = "LEAS_TURSO_CONCURRENT_WRITES";
const LEGACY_CONCURRENT_WRITES_ENV: &str = "XRAY_TUI_TURSO_CONCURRENT_WRITES";
fn concurrent_writes_enabled() -> bool {
    let current = std::env::var(CONCURRENT_WRITES_ENV).ok();
    let legacy = std::env::var(LEGACY_CONCURRENT_WRITES_ENV).ok();
    if current.is_none() && legacy.is_some() {
        tracing::warn!(
            "`{LEGACY_CONCURRENT_WRITES_ENV}` is deprecated; use `{CONCURRENT_WRITES_ENV}`"
        );
    }
    concurrent_writes_from_envs(current.as_deref(), legacy.as_deref())
}

/// The current name wins when both are set, even when the current value is
/// off; the legacy name is read only as the fallback the old docs advertised.
fn concurrent_writes_from_envs(current: Option<&str>, legacy: Option<&str>) -> bool {
    current.map_or_else(
        || concurrent_writes_from_env(legacy),
        |value| concurrent_writes_from_env(Some(value)),
    )
}

fn concurrent_writes_from_env(value: Option<&str>) -> bool {
    value.is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

fn file_journal_mode(path: &Path) -> std::io::Result<Option<u8>> {
    if !path.exists() || std::fs::metadata(path)?.len() < 20 {
        return Ok(None);
    }
    let mut file = std::fs::File::open(path)?;
    let mut header = [0_u8; 20];
    file.read_exact(&mut header)?;
    Ok(Some(header[19]))
}

fn should_use_mvcc(path: &Path, requested_mvcc: bool) -> Result<bool> {
    match file_journal_mode(path)? {
        Some(255) => Ok(true),
        Some(2) => {
            if requested_mvcc {
                tracing::warn!(
                    path = %path.display(),
                    "existing WAL database stays in WAL mode; this engine cannot convert a WAL file to MVCC in place"
                );
            }
            Ok(false)
        }
        Some(_) => Ok(false),
        None => Ok(requested_mvcc),
    }
}

/// Open the long-lived direct reader connection (db-rewamp T13). Mirrors the
/// driver's journal mode so a WAL/MVCC file is read consistently.
async fn open_direct_conn(path: &str, concurrent_writes: bool) -> Result<turso::Connection> {
    let db = turso::Builder::new_local(path)
        .build()
        .await
        .map_err(crate::export::turso_error)?;
    let conn = db.connect().map_err(crate::export::turso_error)?;
    // The builder handle is only needed to open the connection.
    drop(db);
    let journal = if concurrent_writes { "mvcc" } else { "wal" };
    let _ = conn
        .pragma_update("journal_mode", format!("'{journal}'"))
        .await;
    // The per-connection settings `conn()` applies to every pooled connection:
    // the raw link writer runs on THIS connection (its inlined-literal upsert
    // would otherwise grow the driver's unbounded statement cache), and a
    // concurrent writer must queue behind the lock holder rather than fail
    // instantly, exactly as the pooled writers do.
    let _ = conn.pragma_update("busy_timeout", "5000").await;
    let _ = conn.pragma_update("synchronous", "NORMAL").await;
    let _ = conn.pragma_update("foreign_keys", "ON").await;
    if !concurrent_writes {
        let _ = conn.pragma_update("wal_autocheckpoint", "0").await;
    }
    Ok(conn)
}

fn file_driver(path: &str, concurrent_writes: bool) -> crate::driver::Turso {
    let driver = crate::driver::Turso::file(path);
    if concurrent_writes {
        // The checkpoint flag MUST accompany the MVCC opt-in. NOT because the
        // log would grow without bound — the engine AUTO-checkpoints MVCC on the
        // commit path once its logical log passes ~4.12 MB
        // (`should_checkpoint()`, DEFAULT_LOG_CHECKPOINT_THRESHOLD, compared
        // against a BYTE offset) — but because of the MODE that checkpoint takes:
        // with the flag unset it is `CheckpointMode::Truncate`, which blocks both
        // readers and writers for the whole checkpoint; with it set it is
        // `Passive`, a non-blocking drain. So the flag trades a periodic
        // whole-database stall for a background one. (It is also what lets our
        // own batch-end `PRAGMA wal_checkpoint(PASSIVE)` run at all under MVCC —
        // without it the engine refuses that statement.)
        driver
            .concurrent_writes()
            .experimental_mvcc_passive_checkpoint(true)
    } else {
        driver
    }
}

fn remove_stale_mvcc_log_for_wal(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let log_path = std::path::PathBuf::from(format!("{}-log", path.display()));
    if !log_path.exists() {
        return Ok(());
    }
    let mut file = std::fs::File::open(path)?;
    let mut header = [0_u8; 20];
    file.read_exact(&mut header)?;
    if header[18] == 2 && header[19] == 2 {
        std::fs::remove_file(log_path)?;
    }
    Ok(())
}
fn remove_all_db_sidecars(path: &Path) -> std::io::Result<()> {
    for suffix in ["-wal", "-shm", "-log"] {
        let sidecar = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        if sidecar.exists() {
            std::fs::remove_file(sidecar)?;
        }
    }
    Ok(())
}

async fn configure_journal_mode(
    conn: &mut impl toasty::Executor,
    concurrent_writes: bool,
) -> Result<()> {
    let mode = if concurrent_writes { "mvcc" } else { "wal" };
    toasty::sql::query(format!("PRAGMA journal_mode='{mode}'"))
        .exec(conn)
        .await?;
    Ok(())
}

impl Database {
    /// Opens an existing database, or creates one. A failed open propagates and
    /// leaves the file alone; only an explicitly incompatible schema is wiped.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_concurrent_writes(path, concurrent_writes_enabled()).await
    }

    #[allow(
        clippy::significant_drop_tightening,
        reason = "the Turso driver temporaries are consumed by try_open_db in the very next statement; clippy attributes their drop to the whole fn through the generic await"
    )]
    pub async fn open_with_concurrent_writes(
        path: impl AsRef<Path>,
        requested_mvcc: bool,
    ) -> Result<Self> {
        let path_str = path
            .as_ref()
            .to_str()
            .ok_or_else(|| DatabaseError::Generic("invalid db path".into()))?;

        // If file is empty (0 bytes), delete so toasty can create it fresh
        if Path::new(path_str).exists() && std::fs::metadata(path_str)?.len() == 0 {
            std::fs::remove_file(path_str)?;
        }
        remove_stale_mvcc_log_for_wal(Path::new(path_str))?;
        let mut concurrent_writes = should_use_mvcc(Path::new(path_str), requested_mvcc)?;

        let driver = file_driver(path_str, concurrent_writes);
        let mut db = match Self::try_open_db(driver).await {
            Ok(db) => db,
            Err(e) => {
                // This branch used to DELETE the database and recreate it. Any
                // transient failure then became silent data loss: a second
                // instance opening a live file (writer lock held) hit it on
                // 2026-11-10 and wiped a 12 MB feed. A failed open now
                // propagates; the only wipe left is the explicit
                // `IncompatibleSchema` verdict below, which AGENTS decision 4
                // documents.
                tracing::error!(
                    path = %path_str,
                    error = %e,
                    "database open failed; the file was left untouched"
                );
                return Err(e);
            }
        };

        let mut conn = db.connection().await?;

        // The schema's single owner (see `crate::schema`). It replaces the old
        // `user_version` tag, whose only outcomes were "run push_schema" or
        // "delete the file": a supported older version now MIGRATES, and only a
        // file whose cursor names an UNKNOWN schema takes the documented wipe.
        match crate::schema::migrate(&db, &mut conn).await {
            Ok(()) => {}
            Err(crate::error::DatabaseError::IncompatibleSchema(version)) => {
                // A foreign or pre-migration file: unreadable by this code.
                // The pre-alpha policy is a wipe (AGENTS decision 4), now an
                // EXPLICIT verdict rather than an inferred `CREATE TABLE`
                // failure.
                tracing::warn!(
                    version,
                    latest = crate::schema::LATEST,
                    "incompatible DB schema, recreating from scratch"
                );
                drop(conn);
                if Path::new(path_str).exists() {
                    remove_stale_mvcc_log_for_wal(Path::new(path_str))?;
                    std::fs::remove_file(path_str)?;
                }
                remove_all_db_sidecars(Path::new(path_str))?;
                concurrent_writes = requested_mvcc;
                let driver = file_driver(path_str, concurrent_writes);
                db = Self::try_open_db(driver).await?;
                let mut fresh = db.connection().await?;
                crate::schema::migrate(&db, &mut fresh).await?;
                conn = fresh;
            }
            Err(e) => return Err(e),
        }

        configure_journal_mode(&mut conn, concurrent_writes).await?;

        Self::init_default_groups(&mut conn).await?;
        // The ordering keys' DDL now lives in `crate::schema` (run by
        // `migrate` above). What remains here is the DATA work: backfill an
        // empty table, heal absent rows, and recompute keys when the compiled
        // weight tables changed. A database that predates it pays once, here.
        if std::env::var("LEAS_SKIP_RANK_ENSURE").is_err()
            && let Err(e) = crate::endpoint_rank::ensure(&mut conn).await
        {
            tracing::warn!(target: "leas_db", "endpoint_rank: {e}");
        }
        let direct = match open_direct_conn(path_str, concurrent_writes).await {
            Ok(c) => Some(Arc::new(tokio::sync::Mutex::new(c))),
            Err(e) => {
                tracing::warn!(target: "leas_db", "direct reader unavailable: {e}");
                None
            }
        };
        let db = Self {
            db,
            concurrent_writes,
            path: Some(PathBuf::from(path_str)),
            export_lock: Arc::new(tokio::sync::Mutex::new(())),
            direct,
            dirty_ranks: Arc::new(dashmap::DashSet::new()),
            write_gate: tokio::sync::Mutex::new(()),
            last_write_ms: std::sync::atomic::AtomicU64::new(0),
        };
        // One-time: retire the stored shapes no codec can dial (S5) and the
        // retired flow variants (ADR 0018). A failure here must not block the
        // open — the next open retries, and a marker only advances when the
        // work committed. Both run AFTER `schema::migrate`, so the flow
        // normalisation has already repaired a doubled `-udp443` suffix.
        if std::env::var("LEAS_SKIP_INVALID_PURGE").is_err() {
            if let Err(e) = db.purge_invalid_shapes_once().await {
                tracing::warn!(target: "leas_db", "invalid-shape purge: {e}");
            }
            if let Err(e) = db.purge_deprecated_flows_once().await {
                tracing::warn!(target: "leas_db", "deprecated-flow purge: {e}");
            }
            if let Err(e) = db.repair_hysteria2_pins_once().await {
                tracing::warn!(target: "leas_db", "hysteria2 pin repair: {e}");
            }
            if let Err(e) = db.clear_name_markers_once().await {
                tracing::warn!(target: "leas_db", "name-marker clear: {e}");
            }
        }
        Ok(db)
    }

    /// One-time revival of Hysteria2 rows the old base64-SPKI predicate
    /// wrongly parked as `config_invalid`.
    ///
    /// The old marker judged a 64-hex certificate hash as an invalid base64
    /// `SpkiPin`; the new accessor treats the same stored text as the
    /// reference's certificate-DER pin. Clear ONLY `purge_reason` for a pinned
    /// Hysteria2 row whose current shape is dialable; keep errors, latency,
    /// traffic and the next probe untouched. Marker-gated so it runs once.
    async fn repair_hysteria2_pins_once(&self) -> Result<()> {
        const MARKER: &str = "hysteria2_pin_repair";
        const MARKER_VERSION: i64 = 1;
        let mut conn = self.conn().await?;
        if crate::schema::rekey::marker_value(&mut conn, MARKER).await? >= MARKER_VERSION {
            return Ok(());
        }
        let rows = toasty::sql::query(
            "SELECT ps.endpoint_id, ps.protocol_id, p.config FROM profile_stats ps \
             JOIN protocols p ON p.id = ps.protocol_id \
             WHERE ps.purge_reason = 'config_invalid'",
        )
        .exec(&mut conn)
        .await?;
        let mut hits: Vec<(i64, i64)> = Vec::new();
        for row in &rows {
            let toasty_core::stmt::Value::Record(fields) = row else {
                continue;
            };
            let (
                Some(toasty_core::stmt::Value::I64(endpoint)),
                Some(toasty_core::stmt::Value::I64(protocol)),
                Some(config),
            ) = (fields.first(), fields.get(1), fields.get(2))
            else {
                continue;
            };
            let Ok(parsed) =
                crate::codec::decode_value::<leas_proto::proto_spec::ProtocolConfig>(config)
            else {
                continue;
            };
            let leas_proto::proto_spec::ProtocolConfig::Hysteria2(cfg) = &parsed else {
                continue;
            };
            if cfg.cert_pin_sha256.is_none() || cfg.cert_sha256_pin().is_err() {
                continue;
            }
            if leas_proto::proto_spec::is_undialable_shape(&parsed) {
                continue;
            }
            hits.push((*protocol, *endpoint));
        }
        if hits.is_empty() {
            crate::schema::rekey::stamp_marker(&mut conn, MARKER, MARKER_VERSION).await?;
            return Ok(());
        }
        let mut endpoints: Vec<EndpointId> = Vec::new();
        for chunk in hits.chunks(400) {
            let list = chunk
                .iter()
                .map(|(p, e)| format!("({p},{e})"))
                .collect::<Vec<_>>()
                .join(",");
            toasty::sql::query(format!(
                "UPDATE profile_stats SET purge_reason = NULL \
                 WHERE (protocol_id, endpoint_id) IN ({list})"
            ))
            .exec(&mut conn)
            .await?;
            endpoints.extend(chunk.iter().map(|(_, e)| EndpointId::new(*e)));
        }
        drop(conn);
        let _ = self.refresh_endpoint_ranks(&endpoints).await;
        let mut conn = self.conn().await?;
        crate::schema::rekey::stamp_marker(&mut conn, MARKER, MARKER_VERSION).await?;
        Ok(())
    }

    /// One-time retirement of the stored rows the ingest gate now refuses
    /// (spec `2026-11-19-probe-truth-and-ingest-boundary` S5).
    ///
    /// A shape no shipped codec can dial — a `flow` with no TLS/REALITY layer,
    /// or an `ss` "method" that is not a cipher — is not a deprecated variant
    /// (ADR 0018 D-C): it is an invalid config. New imports are refused before
    /// they reach the store; this step gives the rows that arrived earlier the
    /// verdict their shape earns (`config_invalid`), so Purgatory's TTL retires
    /// them instead of the probe budget testing them forever.
    ///
    /// Marker-gated (`app_meta.invalid_shapes_purged`): the scan runs once per
    /// database, never on a normal open. Rows are classified with the SAME
    /// predicates the ingest gate uses, never by a second JSON reading here.
    async fn purge_invalid_shapes_once(&self) -> Result<()> {
        const MARKER: &str = "invalid_shapes_purged";
        // Version 2 added the unrepresentable transport host (the audit's
        // `invalid uri character` class). An existing DB stamped 1 re-runs
        // the scan once; the key stays the same, so no schema change.
        // Version 3 added the Hysteria2 obfs shape (unknown name / missing
        // password). An existing DB stamped 1 or 2 re-runs the scan once; the
        // key stays the same, so no schema change.
        // Version 4 added the VLESS `encryption` value (spec
        // `2026-11-26-undialable-shape-boundary-second-pass` U1): a value no
        // VLESS implementation dials stops re-earning an untestable marker on
        // every probe and earns `config_invalid` instead.
        // 5: canonical `pbk`/`sid`/`pin_sha256`/`mldsa65Verify` values are now
        // part of `is_undialable_shape`; rows stamped 4 need the scan again.
        // 6: REALITY without `pbk` is undefined; rows stamped 5 re-scan once
        // more (the live rows in the 2026-12-10 audit). A missing explicit SNI
        // stays dialable through the endpoint-host fallback.
        const MARKER_VERSION: i64 = 6;
        self.purge_shapes_once(
            MARKER,
            MARKER_VERSION,
            leas_proto::proto_spec::is_undialable_shape,
        )
        .await
    }

    /// One-time retirement of the rows carrying a **retired variant**
    /// (ADR 0018): a VLESS `flow` outside the canonical vision pair, which
    /// every pinned core refuses today and xray ≤ 1.7 dialed.
    ///
    /// A separate marker from the invalid-shape step on purpose: "this never
    /// was a config" (`config_invalid`) and "this was a config no shipped core
    /// dials any more" are different verdicts, and the lists must stay
    /// separately reversible. The verdict value is the same (`config_invalid`
    /// is the only reason the frozen CHECK admits for a shape verdict).
    async fn purge_deprecated_flows_once(&self) -> Result<()> {
        const MARKER: &str = "deprecated_flows_purged";
        const MARKER_VERSION: i64 = 1;
        self.purge_shapes_once(
            MARKER,
            MARKER_VERSION,
            leas_proto::proto_spec::is_deprecated_shape,
        )
        .await
    }

    /// One purge step: scan the live links, classify each row's stored config
    /// with `predicate`, stamp the marker version and refresh the affected
    /// endpoints' ranks. Idempotent through `marker_version`; a failure leaves
    /// the marker unadvanced so the next open retries.
    async fn purge_shapes_once(
        &self,
        marker: &str,
        marker_version: i64,
        predicate: fn(&leas_proto::proto_spec::ProtocolConfig) -> bool,
    ) -> Result<()> {
        const PURGE_PAGE: usize = 400;
        let mut conn = self.conn().await?;
        if crate::schema::rekey::marker_value(&mut conn, marker).await? >= marker_version {
            return Ok(());
        }
        let mut last_key: Option<(i64, i64)> = None;
        #[cfg(test)]
        let mut pages_done = 0usize;
        loop {
            let after = last_key.map_or_else(String::new, |(protocol, endpoint)| {
                format!(
                    " AND (ps.protocol_id > {protocol} OR \
                     (ps.protocol_id = {protocol} AND ps.endpoint_id > {endpoint}))"
                )
            });
            let rows = toasty::sql::query(format!(
                "SELECT ps.endpoint_id, ps.protocol_id, p.config FROM profile_stats ps \
                 JOIN protocols p ON p.id = ps.protocol_id \
                 WHERE ps.purge_reason IS NULL{after} \
                 ORDER BY ps.protocol_id, ps.endpoint_id LIMIT {PURGE_PAGE}"
            ))
            .exec(&mut conn)
            .await?;
            if rows.is_empty() {
                break;
            }
            let page_len = rows.len();
            let mut page_last = None;
            let mut hits: Vec<(i64, i64)> = Vec::new();
            for row in &rows {
                let toasty_core::stmt::Value::Record(fields) = row else {
                    continue;
                };
                let (
                    Some(toasty_core::stmt::Value::I64(endpoint)),
                    Some(toasty_core::stmt::Value::I64(protocol)),
                    Some(config),
                ) = (fields.first(), fields.get(1), fields.get(2))
                else {
                    continue;
                };
                page_last = Some((*protocol, *endpoint));
                let Ok(parsed) =
                    crate::codec::decode_value::<leas_proto::proto_spec::ProtocolConfig>(config)
                else {
                    continue;
                };
                if predicate(&parsed) {
                    hits.push((*protocol, *endpoint));
                }
            }
            drop(rows);
            if !hits.is_empty() {
                for chunk in hits.chunks(400) {
                    let list = chunk
                        .iter()
                        .map(|(p, e)| format!("({p},{e})"))
                        .collect::<Vec<_>>()
                        .join(",");
                    toasty::sql::query(format!(
                        "UPDATE profile_stats SET purge_reason = 'config_invalid', updated_at = {} \
                         WHERE (protocol_id, endpoint_id) IN ({list})",
                        crate::models_toasty::now_epoch()
                    ))
                    .exec(&mut conn)
                    .await?;
                }
                let endpoints: Vec<EndpointId> = hits
                    .iter()
                    .map(|(_, endpoint)| EndpointId::new(*endpoint))
                    .collect();
                drop(conn);
                let _ = self.refresh_endpoint_ranks(&endpoints).await;
                conn = self.conn().await?;
            }
            #[cfg(test)]
            {
                pages_done += 1;
                if FAIL_PURGE_AFTER_PAGES.swap(usize::MAX, std::sync::atomic::Ordering::SeqCst)
                    == pages_done
                {
                    return Err(DatabaseError::Toasty(toasty::Error::serialization_failure(
                        "injected purge failure",
                    )));
                }
            }
            if page_len < PURGE_PAGE {
                break;
            }
            last_key = page_last;
        }
        crate::schema::rekey::stamp_marker(&mut conn, marker, marker_version).await?;
        Ok(())
    }

    /// One-time clear of the `not testable by the native engine: …` verdicts
    /// when the native engine gains a shape (audit §D4). The caller owns the
    /// revision (`leas-native::capability::SUPPORT_REVISION`): this crate
    /// cannot see the capability table, so it cannot derive the version.
    ///
    /// Marker-gated (`app_meta.capability_version`). Only a live row whose
    /// error is the untestable marker is cleared; a real probe failure and a
    /// purge verdict are facts about the link and stay. The cleared endpoint
    /// ranks are refreshed because a real-error tier change moves them.
    pub async fn clear_stale_capability_verdicts(&self, version: i64) -> Result<()> {
        const MARKER: &str = "capability_version";
        let mut conn = self.conn().await?;
        if crate::schema::rekey::marker_value(&mut conn, MARKER).await? >= version {
            return Ok(());
        }
        let pattern = format!("{}%", crate::UNTESTABLE_PREFIX);
        let rows = toasty::sql::query(format!(
            "SELECT DISTINCT endpoint_id FROM profile_stats WHERE error_kind = 'real' \
             AND error_text LIKE {} AND purge_reason IS NULL",
            sql_lit(&pattern)
        ))
        .exec(&mut conn)
        .await?;
        let ids: Vec<i64> = rows
            .iter()
            .filter_map(|row| match row {
                toasty_core::stmt::Value::Record(f) => match f.first() {
                    Some(toasty_core::stmt::Value::I64(id)) => Some(*id),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let mut endpoints: Vec<EndpointId> = Vec::new();
        for chunk in ids.chunks(400) {
            let list = chunk
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            toasty::sql::query(format!(
                "UPDATE profile_stats SET error = NULL, error_kind = NULL, \
                 error_text = NULL, error_stage = NULL, error_cause = NULL, \
                 updated_at = {} WHERE endpoint_id IN ({list}) AND error_kind = 'real' \
                 AND error_text LIKE {} AND purge_reason IS NULL",
                crate::models_toasty::now_epoch(),
                sql_lit(&pattern)
            ))
            .exec(&mut conn)
            .await?;
            endpoints.extend(chunk.iter().map(|id| EndpointId::new(*id)));
        }
        drop(conn);
        if !endpoints.is_empty() {
            let _ = self.refresh_endpoint_ranks(&endpoints).await;
        }
        let mut conn = self.conn().await?;
        crate::schema::rekey::stamp_marker(&mut conn, MARKER, version).await?;
        Ok(())
    }

    /// True when this handle reads the page through the long-lived direct
    /// turso connection (T13) — a file-backed database. False for an in-memory
    /// one, which uses the toasty execution path.
    #[must_use]
    pub const fn uses_direct_reader(&self) -> bool {
        self.direct.is_some()
    }
    /// Mark endpoints as needing their ordering keys recomputed.
    pub fn mark_endpoint_ranks_dirty(&self, endpoint_ids: &[EndpointId]) {
        for id in endpoint_ids {
            self.dirty_ranks.insert(*id);
        }
    }

    /// Number of endpoints currently pending rank recalculation.
    #[must_use]
    pub fn dirty_rank_count(&self) -> usize {
        self.dirty_ranks.len()
    }

    /// Drain and recompute stored keys for all dirty endpoints.
    ///
    /// Ids are removed up front so a re-mark landing during the refresh
    /// survives; on refresh FAILURE they are re-inserted, or those endpoints
    /// would never be refreshed again (busy exhaustion is real — the refresh
    /// retries 5×, then gives up).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn drain_dirty_ranks(&self) -> Result<usize> {
        if self.dirty_ranks.is_empty() {
            return Ok(0);
        }
        let ids: Vec<EndpointId> = self.dirty_ranks.iter().map(|entry| *entry).collect();
        if ids.is_empty() {
            return Ok(0);
        }
        for id in &ids {
            self.dirty_ranks.remove(id);
        }
        // Chunk by the same bound the refresh loader uses: a feed-wide import
        // can dirty every endpoint, and one giant IN list would be a second
        // long transaction. A failed chunk re-inserts that chunk and the
        // untouched tail; earlier chunks stay committed.
        let chunk = crate::endpoint_rank::RANK_CHUNK;
        let mut written = 0;
        for (index, part) in ids.chunks(chunk).enumerate() {
            match self.refresh_endpoint_ranks(part).await {
                Ok(n) => written += n,
                Err(err) => {
                    for id in &ids[index * chunk..] {
                        self.dirty_ranks.insert(*id);
                    }
                    return Err(err);
                }
            }
        }
        Ok(written)
    }

    /// Open a toasty DB by constructing builder. Separate for recovery logic.
    async fn try_open_db(driver: crate::driver::Turso) -> Result<toasty::Db> {
        let db = toasty::Db::builder()
            // Bind values on the `toasty::query` event. The monitoring spec
            // names this knob (`:21`, `:23`); it was referenced nowhere in the
            // tree. SAFETY: params reach only the SESSION-ONLY `detail`
            // channel — `LogVisitor::split` keeps them out of `LogMessage`, so
            // a bind carrying `protocols.config` (UUIDs, passwords) is never
            // persisted to heed, which is non-goal 10 of that spec.
            .log_statement_params(true)
            .models(toasty::models!(
                Endpoint,
                Protocol,
                ProfileStats,
                EndpointGroup,
                Group,
                RoutingRule,
                DnsSetting,
                DnsSource,
                DnsResolver,
                DnsSourceResolver,
                RouteProbes,
                AppMeta,
                EndpointRank,
                EndpointIp
            ))
            .build(driver)
            .await?;
        Ok(db)
    }

    /// Acquire a pooled connection.
    ///
    /// The `SQLite` per-connection settings the pooled connections need
    /// (`busy_timeout` 5 s, `synchronous=NORMAL`, `foreign_keys=ON`) are
    /// applied once per physical connection by the driver's pool create hook.
    /// Without the busy-wait, concurrent writers (enrichment resolutions,
    /// ping-buffer flushes) fail instantly with "database is locked" instead of
    /// queuing behind the lock holder — the 850-line "database is locked" class
    /// in the dumps.
    async fn conn(&self) -> Result<toasty::Connection> {
        // The 2026-11-24 audit's 806/812 s statements were unattributable:
        // toasty's `QueryLog` times the exec but says nothing about the pool
        // checkout, which is where a single-writer WAL backlog is paid.
        let started = std::time::Instant::now();
        // Report BEFORE propagating: a checkout that waited and then failed is
        // the most pathological case, and `?` below would hide it.
        let conn = self.db.connection().await;
        crate::driver::conn_timing::report_checkout(started.elapsed());
        let conn = conn?;
        // The per-connection settings (`busy_timeout`, `synchronous`,
        // `foreign_keys`) are applied ONCE per physical connection by the
        // driver's pool create hook (`driver/mod.rs::connect`). They used to be
        // re-issued here on every checkout — two statements, measured 20–33 µs
        // per database call — after the first checkout already set them.
        Ok(conn)
    }

    /// The writer admission gate. Hold for the whole write transaction, never
    /// for staged work. Also stamps `last_write_ms` for the idle checkpoint.
    pub(crate) async fn write_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        let guard = self.write_gate.lock().await;
        self.last_write_ms.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            std::sync::atomic::Ordering::Relaxed,
        );
        guard
    }

    /// Epoch milliseconds of the last write-gate acquisition.
    #[must_use]
    pub(crate) fn last_write_ms(&self) -> u64 {
        self.last_write_ms
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the idle monitor should run a PASSIVE checkpoint: the writer
    /// has been quiet for 2 s, or the WAL outgrew its 128 MiB cap.
    #[must_use]
    pub fn checkpoint_due(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let quiet =
            now.saturating_sub(self.last_write_ms()) >= 2_000 && self.write_gate.try_lock().is_ok();
        quiet || self.wal_bytes() > 128 << 20
    }

    /// Size of the WAL sidecar, or 0 for an in-memory/nonexistent file.
    #[must_use]
    pub fn wal_bytes(&self) -> u64 {
        self.path
            .as_ref()
            .and_then(|p| {
                let mut wal = p.clone().into_os_string();
                wal.push("-wal");
                std::fs::metadata(wal).ok()
            })
            .map_or(0, |m| m.len())
    }

    /// Non-blocking WAL drain for the idle monitor (T6). Returns the engine's
    /// status row count; callers ignore it.
    pub async fn checkpoint_passive(&self) -> Result<()> {
        // Bounded gate acquisition (2026-12-12 DB optimization T5): the idle
        // monitor calls this only when `checkpoint_due` saw the gate free,
        // but a writer can take it in between. Waiting for it here would
        // then hold the gate for the whole checkpoint beside that writer —
        // and a checkpoint under load measured 73 s in the 2026-12-11
        // export. Skip instead; the next idle tick retries. EXCEPT when
        // the WAL is over its 128 MiB cap (`checkpoint_due` is then
        // unconditional and autocheckpoint is off, so repeated skips
        // would never drain — the ENOSPC mechanism of invariant 8): over
        // cap, wait for the gate like the pre-T5 code did. The gate is
        // still held across the checkpoint itself: dropping it needs the
        // T5 lab's writer-concurrency proof, which was inconclusive
        // (coarse-grained writer batches), so serialization stays.
        let _gate = match self.write_gate.try_lock() {
            Ok(gate) => gate,
            Err(_) if self.wal_bytes() > 128 << 20 => self.write_gate.lock().await,
            Err(_) => return Ok(()),
        };
        let mut conn = self.conn().await?;
        let _ = toasty::sql::query("PRAGMA wal_checkpoint(PASSIVE)")
            .exec(&mut conn)
            .await?;
        Ok(())
    }

    /// Public pooled-connection accessor for callers building typed
    /// create/update statements (Task 10 writes; integration tests).
    pub async fn connection(&self) -> Result<toasty::Connection> {
        self.conn().await
    }
    /// Whether this database handle was opened with Turso MVCC transactions.
    #[must_use]
    pub const fn uses_concurrent_writes(&self) -> bool {
        self.concurrent_writes
    }

    /// Acquire the process-local export gate for a complete streaming export.
    pub async fn export_guard(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.export_lock.clone().lock_owned().await
    }
    pub(crate) fn export_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub async fn in_memory() -> Result<Self> {
        let driver = crate::driver::Turso::in_memory();
        let db = toasty::Db::builder()
            .models(toasty::models!(
                Endpoint,
                Protocol,
                ProfileStats,
                EndpointGroup,
                Group,
                RoutingRule,
                DnsSetting,
                DnsSource,
                DnsResolver,
                DnsSourceResolver,
                RouteProbes,
                AppMeta,
                EndpointRank,
                EndpointIp
            ))
            .build(driver)
            .await?;

        let mut conn = db.connection().await?;
        // Same single schema owner as the file path (see `crate::schema`): on an
        // in-memory database the cursor is always 0, so this creates the tables
        // and the raw DDL exactly once.
        crate::schema::migrate(&db, &mut conn).await?;

        Self::init_default_groups(&mut conn).await?;
        // The ordering keys' DDL now lives in `crate::schema` (run by
        // `migrate` above). What remains here is the DATA work: backfill an
        // empty table, heal absent rows, and recompute keys when the compiled
        // weight tables changed. A database that predates it pays once, here.
        if std::env::var("LEAS_SKIP_RANK_ENSURE").is_err()
            && let Err(e) = crate::endpoint_rank::ensure(&mut conn).await
        {
            tracing::warn!(target: "leas_db", "endpoint_rank: {e}");
        }
        Ok(Self {
            db,
            concurrent_writes: false,
            path: None,
            export_lock: Arc::new(tokio::sync::Mutex::new(())),
            direct: None,
            dirty_ranks: Arc::new(dashmap::DashSet::new()),
            write_gate: tokio::sync::Mutex::new(()),
            last_write_ms: std::sync::atomic::AtomicU64::new(0),
        })
    }

    async fn init_default_groups(conn: &mut impl toasty::Executor) -> Result<()> {
        let count = Group::all().count().exec(conn).await?;
        if count == 0 {
            Group::create()
                .id(uuid::Uuid::new_v4().to_string())
                .name(Some("Default".to_string()))
                .enabled(true)
                .sort_order(Some(0))
                .into_statement()
                .exec(conn)
                .await?;
        }
        Ok(())
    }
}

/// Prepared link width: 24 columns × 50 rows = 1 200 binds, the measured
/// memory/flat-throughput point; the literal writer's 400 would bind 9 600.
const LINK_PREPARED_ROWS: usize = 50;

/// Endpoints per transaction in [`Database::update_endpoint_resolutions`].
/// One transaction carries the `resolved_at` update, the address-set rewrite
/// (one delete + a country read + one insert per surviving address) and one
/// rank refresh for the chunk — bounded enough that the plan read can
/// interleave, wide enough to collapse the flush's per-endpoint commits.
const RESOLUTION_CHUNK: usize = 64;

/// A SQL TEXT literal: single quotes doubled, so a stored error message can
/// never terminate the literal. The values come from our own rows, never from
/// user input at this layer.
#[must_use]
pub fn sql_lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push('\'');
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

const LINK_COMPARE_KEYS: &str = "protocol_id, endpoint_id";

/// The prepared `INSERT … VALUES (…),(…)` prefix for both link writers; the
/// column order is the binder's order in [`link_values`].
const LINK_UPSERT_PREFIX: &str = "/*leas:prepared*/ INSERT INTO profile_stats (protocol_id, endpoint_id, \
     last_used_at, last_seen_at, latency_real_delay, latency_fast_delay, latency_ip, \
     latency_auth, speed_bps, \
     error, error_kind, error_text, error_stage, error_cause, purge_reason, \
     traffic_today_up, traffic_today_down, \
     traffic_total_up, traffic_total_down, created_at, updated_at, version, \
     stab_mask, stab_len) VALUES ";

/// The `ON CONFLICT (protocol_id, endpoint_id) …` action for one patch's column
/// groups.
///
/// An existing row is written with exactly the patch's groups, so a column
/// another writer owns (`last_used_at`) or another group owns keeps its
/// persisted value — the disjointness [`LinkGroups`] exists for. A patch that
/// carries no group at all only creates a missing row (`DO NOTHING`).
fn link_patch_conflict_sql(groups: LinkGroups) -> String {
    let (has_result, has_purge, has_traffic, has_stab, has_seen) = (
        groups.contains(LinkGroups::RESULT),
        groups.contains(LinkGroups::PURGE),
        groups.contains(LinkGroups::TRAFFIC),
        groups.contains(LinkGroups::STAB),
        groups.contains(LinkGroups::SEEN),
    );
    let mut sets: Vec<&str> = Vec::with_capacity(17);
    if has_result {
        sets.extend_from_slice(&[
            "latency_real_delay = excluded.latency_real_delay",
            "latency_fast_delay = excluded.latency_fast_delay",
            "latency_ip = excluded.latency_ip",
            "latency_auth = excluded.latency_auth",
            "speed_bps = excluded.speed_bps",
            "error = excluded.error",
            "error_kind = excluded.error_kind",
            "error_text = excluded.error_text",
            "error_stage = excluded.error_stage",
            "error_cause = excluded.error_cause",
        ]);
    }
    if has_purge {
        sets.push("purge_reason = excluded.purge_reason");
    }
    if has_traffic {
        sets.extend_from_slice(&[
            "traffic_today_up = excluded.traffic_today_up",
            "traffic_today_down = excluded.traffic_today_down",
            "traffic_total_up = excluded.traffic_total_up",
            "traffic_total_down = excluded.traffic_total_down",
        ]);
    }
    if has_stab {
        sets.extend_from_slice(&[
            "stab_mask = excluded.stab_mask",
            "stab_len = excluded.stab_len",
        ]);
    }
    if has_seen {
        // `MAX`, not assignment: the import writer owns the same column with an
        // unconditional SET, so a patch staged from an older snapshot must not
        // move the stamp backwards.
        sets.push("last_seen_at = MAX(excluded.last_seen_at, last_seen_at)");
    }
    if sets.is_empty() {
        return format!(" ON CONFLICT({LINK_COMPARE_KEYS}) DO NOTHING");
    }
    sets.push("updated_at = excluded.updated_at");
    // `version` is the row's own optimistic-concurrency counter, so it only
    // ever moves forward — the values tuple's `1` applies to a fresh row.
    sets.push("version = version + 1");
    format!(
        " ON CONFLICT({LINK_COMPARE_KEYS}) DO UPDATE SET {}",
        sets.join(", ")
    )
}

/// The `ON CONFLICT` action of the import/refresh writer: SOURCE columns only.
///
/// The caller's snapshot comes from a fresh parse, so writing the RESULT columns
/// (`latency*`, `speed_bps`, `error*`) or the TRAFFIC counters on update
/// silently wipes the measurements and counters the ping pipeline and the stats
/// poller own — the whole-row shape this replaced did exactly that
/// (2026-09-15: an import refresh running beside a Fast+Real batch destroyed
/// every fast latency it had just written). `last_used_at` is likewise never
/// touched here (its owner is [`Database::update_last_used`]).
const LINK_SOURCE_CONFLICT_SQL: &str = " ON CONFLICT(protocol_id, endpoint_id) DO NOTHING";

/// One multi-row upsert statement for a set of rows whose conflict action is
/// uniform.
async fn exec_link_upsert(
    tx: &mut impl toasty::Executor,
    rows: &[ProfileStats],
    conflict: &str,
    now: i64,
) -> Result<()> {
    let spec = crate::bulk::BulkSpec {
        prefix: LINK_UPSERT_PREFIX,
        suffix: conflict,
        cols: 24,
        width: LINK_PREPARED_ROWS,
    };
    let mut sink = crate::bulk::BulkSink::new(&spec);
    for link in rows {
        sink.push(tx, link_values(link, now)).await?;
    }
    sink.finish(tx).await
}

fn opt_i64(value: Option<i64>) -> TypedValue {
    TypedValue {
        value: value.map_or(Value::Null, Value::I64),
        ty: db::Type::Integer(8),
    }
}

fn opt_text(value: Option<&str>) -> TypedValue {
    TypedValue {
        value: value.map_or(Value::Null, |v| Value::String(v.to_owned())),
        ty: db::Type::Text,
    }
}

fn link_values(link: &ProfileStats, now: i64) -> Vec<TypedValue> {
    let (error, kind, text, stage, cause) =
        link.error
            .as_ref()
            .map_or((false, None, None, None, None), |e| {
                (
                    true,
                    Some(error_kind_str(e.kind)),
                    Some(e.text.as_str()),
                    e.stage.map(failure_stage_str),
                    e.cause.map(failure_cause_str),
                )
            });
    vec![
        typed_i64(link.protocol_id.get()),
        typed_i64(link.endpoint_id.get()),
        opt_i64(None),
        typed_i64(link.last_seen_at),
        opt_i64(link.latency.real_delay.map(i64::from)),
        opt_i64(link.latency.fast_delay.map(i64::from)),
        opt_text(link.latency.ip.as_deref()),
        opt_i64(link.latency.auth),
        opt_i64(link.speed_bps),
        opt_i64(error.then_some(1)),
        opt_text(kind),
        opt_text(text),
        opt_text(stage),
        opt_text(cause),
        opt_text(link.purge_reason.map(purge_reason_str)),
        typed_i64(link.traffic.today_up),
        typed_i64(link.traffic.today_down),
        typed_i64(link.traffic.total_up),
        typed_i64(link.traffic.total_down),
        typed_i64(now),
        typed_i64(now),
        typed_i64(1),
        typed_i64(link.stab_mask),
        typed_i64(link.stab_len),
    ]
}

/// The `CHECK`-constrained storage text of a [`ProfileErr`] variant. An
/// exhaustive match, so a new variant cannot be forgotten; a wrong string is
/// rejected by the column's CHECK constraint rather than stored.
pub(crate) const fn error_kind_str(kind: crate::models_toasty::ProfileErr) -> &'static str {
    match kind {
        crate::models_toasty::ProfileErr::Real => "real",
        crate::models_toasty::ProfileErr::Fast => "fast",
        crate::models_toasty::ProfileErr::Name => "name",
    }
}

/// The storage text of a [`FailureStage`](crate::models_toasty::FailureStage).
///
/// Unlike `error_kind`, the pair columns carry NO value CHECK (the pair trigger
/// only enforces both-or-none), so a wrong spelling would store silently. The
/// SQL round-trip test (`link_upsert_persists_the_failure_pair`) reads the row
/// back through the typed embed, whose decode is the guard.
pub(crate) const fn failure_stage_str(stage: crate::models_toasty::FailureStage) -> &'static str {
    use crate::models_toasty::FailureStage as S;
    match stage {
        S::Dial => "dial",
        S::Transport => "transport",
        S::Protocol => "protocol",
        S::Target => "target",
    }
}

/// The storage text of a [`FailureCause`](crate::models_toasty::FailureCause);
/// see [`failure_stage_str`] for why there is no CHECK to catch a typo.
pub(crate) const fn failure_cause_str(cause: crate::models_toasty::FailureCause) -> &'static str {
    use crate::models_toasty::FailureCause as C;
    match cause {
        C::Timeout => "timeout",
        C::Refused => "refused",
        C::NoRoute => "no_route",
        C::Nxdomain => "nxdomain",
        C::Alert => "alert",
        C::Status => "status",
        C::Framing => "framing",
        C::Config => "config",
        C::Io => "io",
    }
}

/// The `CHECK`-constrained storage text of a [`PurgeReason`] variant, spelled
/// the way toasty's derive renders it (`snake_case`, verified by the column-shape
/// probe of 2026-09-17). A wrong spelling is refused by the column CHECK, and
/// `apply_link_patches_isolates_column_groups` (tests/integration.rs) executes
/// this statement and proves the group it belongs to.
const fn purge_reason_str(reason: crate::models_toasty::PurgeReason) -> &'static str {
    use crate::models_toasty::PurgeReason;
    match reason {
        PurgeReason::RealityFallback => "reality_fallback",
        PurgeReason::CertificateMismatch => "certificate_mismatch",
        PurgeReason::CertificateExpired => "certificate_expired",
        PurgeReason::NotTls => "not_tls",
        PurgeReason::ConfigInvalid => "config_invalid",
        PurgeReason::TransportRejected => "transport_rejected",
        PurgeReason::OriginUnreachable => "origin_unreachable",
        PurgeReason::CredentialRejected => "credential_rejected",
    }
}

impl Database {
    /// Read a value from the typed `app_meta` key/value table, `None` when the key
    /// is absent.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn meta_get(&self, key: &str) -> Result<Option<String>> {
        let mut conn = self.conn().await?;
        let row = AppMeta::filter_by_key(key.to_owned())
            .first()
            .exec(&mut conn)
            .await?;
        Ok(row.map(|m| m.value))
    }

    /// Upsert a value into `app_meta`.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        let mut conn = self.conn().await?;
        AppMeta::upsert_by_key(key.to_owned())
            .value(value.to_owned())
            .exec(&mut conn)
            .await?;
        Ok(())
    }
}

/// Extract the first INTEGER column of the first row (used for PRAGMA reads).
pub(crate) fn first_i64(rows: &[Value]) -> Option<i64> {
    rows.first().and_then(|v| {
        if let Value::Record(fields) = v {
            fields.first().and_then(|f| match f {
                Value::I64(n) => Some(*n),
                _ => None,
            })
        } else {
            None
        }
    })
}

// ── Read queries (public API) ───────────────────────────────────────────

impl Database {
    /// Single endpoint by id with all links and protocols.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn get_endpoint(&self, id: EndpointId) -> Result<Option<EndpointRow>> {
        let mut conn = self.conn().await?;
        let endpoint = Endpoint::filter_by_id(id).first().exec(&mut conn).await?;
        let Some(endpoint) = endpoint else {
            return Ok(None);
        };
        let mut rows = self.load_endpoint_rows(vec![endpoint], &mut conn).await?;
        Ok(rows.pop())
    }

    /// Look up endpoint row by link protocol id (p.id not e.id).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn get_endpoint_by_protocol_id(
        &self,
        protocol_id: ProtocolId,
    ) -> Result<Option<EndpointRow>> {
        let mut conn = self.conn().await?;
        let link = ProfileStats::filter(ProfileStats::fields().protocol_id().eq(protocol_id))
            .first()
            .exec(&mut conn)
            .await?;
        let Some(link) = link else {
            return Ok(None);
        };
        let endpoint = Endpoint::filter_by_id(link.endpoint_id)
            .first()
            .exec(&mut conn)
            .await?;
        let Some(endpoint) = endpoint else {
            return Ok(None);
        };
        let mut rows = self.load_endpoint_rows(vec![endpoint], &mut conn).await?;
        Ok(rows.pop())
    }

    /// One `profile_stats` row by its composite key.
    ///
    /// The scheduler gate's `refresh` for a plain `Database` backend (the
    /// write-behind writer answers from its staged map instead).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn read_link_row(
        &self,
        protocol_id: ProtocolId,
        endpoint_id: EndpointId,
    ) -> Result<Option<ProfileStats>> {
        let mut conn = self.conn().await?;
        Ok(
            ProfileStats::filter_by_protocol_id_and_endpoint_id(protocol_id, endpoint_id)
                .first()
                .exec(&mut conn)
                .await?,
        )
    }

    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn get_all_groups(&self) -> Result<Vec<Group>> {
        let mut conn = self.conn().await?;
        let groups: Vec<Group> = Group::all()
            .order_by(Group::fields().sort_order().asc())
            .exec(&mut conn)
            .await?;
        Ok(groups)
    }

    /// Members per group, one row per `endpoint_groups` link: the Sources
    /// tab's `Endpoints` column. The typed model has no COUNT aggregate, so
    /// the links are loaded and folded in memory — the caller refreshes this
    /// once per tab entry, not per row.
    pub async fn get_group_member_counts(&self) -> Result<RapidHashMap<String, usize>> {
        let mut conn = self.conn().await?;
        // COUNT(*) per group in SQL. The typed form loaded EVERY membership row
        // — one row per (endpoint, group), tens of thousands — through the
        // decode layer to count them in Rust; `index_endpoint_groups_by_group_id`
        // serves this as a covering scan of the group column.
        let rows =
            toasty::sql::query("SELECT group_id, COUNT(*) FROM endpoint_groups GROUP BY group_id")
                .exec(&mut conn)
                .await?;
        let mut counts: RapidHashMap<String, usize> = RapidHashMap::new();
        for row in &rows {
            let toasty_core::stmt::Value::Record(record) = row else {
                continue;
            };
            let Some(toasty_core::stmt::Value::String(group_id)) = record.fields.first() else {
                continue;
            };
            let Some(toasty_core::stmt::Value::I64(count)) = record.fields.get(1) else {
                continue;
            };
            counts.insert(group_id.clone(), usize::try_from(*count).unwrap_or(0));
        }
        Ok(counts)
    }

    /// Groups enabled with a non-empty url whose refresh window has elapsed:
    /// `last_refreshed IS NULL` or `last_refreshed + refresh_interval minutes
    /// < now` (`refresh_interval` defaults to 1440 minutes, matching the old
    /// subscription update interval). Ordered by `sort_order`.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn get_groups_due_update(&self) -> Result<Vec<Group>> {
        let mut conn = self.conn().await?;
        let candidates: Vec<Group> = Group::filter(Group::fields().enabled().eq(true))
            .filter(Group::fields().url().is_some())
            .order_by(Group::fields().sort_order().asc())
            .exec(&mut conn)
            .await?;
        let now = now_epoch();
        let mut due = Vec::new();
        for group in candidates {
            if group.url.as_deref().is_none_or(str::is_empty) {
                continue;
            }
            match group.last_refreshed {
                None => due.push(group),
                Some(last) => {
                    let interval = group.refresh_interval.unwrap_or(1440) * 60;
                    if last.saturating_add(interval) < now {
                        due.push(group);
                    }
                }
            }
        }
        Ok(due)
    }

    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn get_all_routing_rules(&self) -> Result<Vec<RoutingRule>> {
        let mut conn = self.conn().await?;
        let rules: Vec<RoutingRule> = RoutingRule::all()
            .order_by(RoutingRule::fields().sort_order().asc())
            .exec(&mut conn)
            .await?;
        Ok(rules)
    }

    /// The (single) DNS settings row, if any.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn get_dns_settings(&self) -> Result<Option<DnsSetting>> {
        let mut conn = self.conn().await?;
        let settings: Vec<DnsSetting> = DnsSetting::all().exec(&mut conn).await?;
        Ok(settings.into_iter().next())
    }

    /// Assemble the page's rows in the page's order, typed.
    ///
    /// The reference implementation of the page's row shape: the ordering is
    /// the decision-16 law ([`EndpointRow::sort_links_by_test_priority`], the
    /// single source — SQL never re-derives it) and the page order is the
    /// caller's `ids`. [`Self::load_page_projection`] returns the same rows
    /// from one statement; the parity test in `tests/profiles_query.rs` pins
    /// the two together, and this path stays as their oracle.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn load_page_rows(
        &self,
        ids: &[EndpointId],
        domain: leas_linkstate::LinkDomain,
    ) -> Result<Vec<EndpointRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.conn().await?;
        let endpoints: Vec<Endpoint> =
            Endpoint::filter(toasty::stmt::in_list(Endpoint::fields().id(), ids.to_vec()))
                .exec(&mut conn)
                .await?;
        let mut rows = self.load_endpoint_rows(endpoints, &mut conn).await?;
        drop(conn);

        // The same domain filter the projection applies in SQL, so the two page
        // readers stay interchangeable (their parity test pins it).
        // `load_endpoint_rows` itself stays unfiltered: the single-endpoint
        // lookups must still see a purged link — that is how it gets re-proved.
        if domain != leas_linkstate::LinkDomain::All {
            let cutoff = crate::endpoint_rank::active_cutoff();
            for row in &mut rows {
                row.links.retain(|l| {
                    leas_linkstate::LinkDomain::classify(
                        l.purge_reason.is_some(),
                        l.last_seen_at,
                        cutoff,
                    ) == domain
                });
                row.select_best_measured_link();
            }
        }

        // Page order, not id order: the caller's sequence IS the display order.
        let mut by_id: RapidHashMap<EndpointId, EndpointRow> =
            rows.into_iter().map(|row| (row.endpoint.id, row)).collect();
        Ok(ids.iter().filter_map(|id| by_id.remove(id)).collect())
    }

    /// Assemble [`EndpointRow`]s for a small endpoint set (the single-endpoint
    /// lookups [`Self::get_endpoint`] / [`Self::get_endpoint_by_protocol_id`]
    /// — the tab loads go through [`Self::load_tab_rows`] instead).
    ///
    /// Loads the page's links with one `endpoint_id IN (...)` statement; the
    /// set is ≤1 endpoint here, so the row-value expansion cost that makes
    /// `in_list` untenable at 10k+ ids (see [`Self::load_tab_rows`]) never
    /// applies. Protocols are joined in memory (bounded by distinct configs).
    async fn load_endpoint_rows(
        &self,
        endpoints: Vec<Endpoint>,
        conn: &mut toasty::Connection,
    ) -> Result<Vec<EndpointRow>> {
        if endpoints.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<EndpointId> = endpoints.iter().map(|e| e.id).collect();
        // Newtype embed paths expose only `.eq()`; build the IN filter through
        // `stmt::in_list` (the field struct implements `IntoExpr<EndpointId>`).
        let links: Vec<ProfileStats> = ProfileStats::filter(toasty::stmt::in_list(
            ProfileStats::fields().endpoint_id(),
            ids.clone(),
        ))
        .exec(conn)
        .await?;
        // Only the protocols THIS page's links reference. The whole-table read
        // (6,111 rows here) decoded every `Protocol` model per page load —
        // ~0.47 s of the ~2.2 s a page-boundary move cost at 7.7k endpoints —
        // and the page only ever looks up the few ids its own links carry.
        let mut protocol_ids: Vec<ProtocolId> = links.iter().map(|l| l.protocol_id).collect();
        protocol_ids.sort_unstable();
        protocol_ids.dedup();
        let protocols: Vec<Protocol> = if protocol_ids.is_empty() {
            Vec::new()
        } else {
            Protocol::filter(toasty::stmt::in_list(Protocol::fields().id(), protocol_ids))
                .exec(conn)
                .await?
        };
        let protocol_by_id: RapidHashMap<ProtocolId, Protocol> =
            protocols.into_iter().map(|p| (p.id, p)).collect();

        let mut by_endpoint: RapidHashMap<EndpointId, Vec<ProfileStats>> = RapidHashMap::new();
        for link in links {
            by_endpoint.entry(link.endpoint_id).or_default().push(link);
        }
        // The address set is a table of its own now: one id-inlined read for
        // the whole set, exactly like the links above.
        let mut resolved = crate::endpoint_ip::load(conn, &ids).await?;

        let mut rows = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let links = by_endpoint.remove(&endpoint.id).unwrap_or_default();
            let protocols = links
                .iter()
                .filter_map(|l| {
                    protocol_by_id
                        .get(&l.protocol_id)
                        .map(|p| (p.id, p.clone()))
                })
                .collect();
            let resolved_ips = resolved.remove(&endpoint.id).unwrap_or_default();
            let dns_unresolved = crate::endpoint_rank::dns_unresolved_endpoint(
                endpoint.domain.as_str(),
                !resolved_ips.is_empty(),
            );
            let mut row = EndpointRow {
                endpoint,
                links,
                protocols,
                resolved_ips,
                selected_protocol: 0,
                expanded: false,
            };
            row.sort_links_by_test_priority(dns_unresolved);
            // Single-row display follows the best measured link (survives
            // restarts via the persisted latency columns); the sub-table
            // keeps test-priority order.
            row.select_best_measured_link();
            rows.push(row);
        }
        // Deterministic page order (the newtype id path cannot be ordered in SQL).
        rows.sort_by_key(|r| r.endpoint.id);
        Ok(rows)
    }
}

// ── Write methods (public API) ─────────────────────────────────────────

impl Database {
    // ── Upserts (idempotent, natural-key dedup) ──────────────────────────

    /// Insert or update one endpoint by id.
    ///
    /// Replaces the endpoint's identity fields (`host`, `host_type`, `port`,
    /// `ports`, `last_source`). The resolution state (the `endpoint_ip`
    /// address set and `endpoints.resolved_at`) and the manual protocol
    /// override are owned by their dedicated writes
    /// ([`Self::update_endpoint_resolution`], [`Self::set_manual_override`])
    /// and are preserved on update — this matches the old subscription path,
    /// which never clobbered an existing endpoint's resolution state
    /// (INSERT OR IGNORE).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn upsert_endpoint(&self, e: &Endpoint) -> Result<()> {
        let db = self;
        let endpoint = e.clone();
        retry_on_busy(
            move || {
                let endpoint = endpoint.clone();
                async move {
                    let mut conn = db.conn().await?;
                    Endpoint::upsert_by_id(endpoint.id)
                        .domain(endpoint.domain.clone())
                        .sub_domain(endpoint.sub_domain.clone())
                        .port(endpoint.port)
                        .ports(endpoint.ports.clone())
                        .last_source(endpoint.last_source.clone())
                        .on_create(|create| create.created_at(now_epoch()))
                        .exec(&mut conn)
                        .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Insert or update one protocol row by id.
    ///
    /// The `config` deferred JSON column is read via `.get()`, which panics when
    /// unloaded — a default read path (including the crate's own
    /// `load_endpoint_rows`, which never includes deferred data) yields an
    /// unloaded `Protocol`. Callers must pass a freshly-built struct or one
    /// Every protocol row with its config loaded, for the binary's one
    /// capability pass after open/import.
    pub async fn protocols_for_capability(&self) -> Result<Vec<Protocol>> {
        const PAGE: usize = 400;
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let page = self.protocols_for_capability_page(after, PAGE).await?;
            let full = page.len() == PAGE;
            if let Some(last) = page.last() {
                after = Some(last.id);
            }
            out.extend(page);
            if !full {
                break;
            }
        }
        Ok(out)
    }

    /// One keyset page of protocol rows with config loaded for capability
    /// reconciliation. The boot caller loops pages so a large protocol table
    /// never materializes all configs at once. `after` is exclusive; rows are
    /// ordered by id.
    pub async fn protocols_for_capability_page(
        &self,
        after: Option<ProtocolId>,
        limit: usize,
    ) -> Result<Vec<Protocol>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut conn = self.connection().await?;
        let query = match after {
            Some(id) => Protocol::filter(Protocol::fields().id().gt(id)),
            None => Protocol::all(),
        };
        Ok(query
            .include(Protocol::fields().config())
            .order_by(Protocol::fields().id().asc())
            .limit(limit)
            .exec(&mut conn)
            .await?)
    }

    /// Persist capability verdicts; re-derive the link states after the commit
    /// (the dirty drain below), not inside the verdict transaction. `updates` is `(protocol_id, testability, reason_code)`; an
    /// unchanged pair is still harmless (the state write is guarded).
    pub async fn set_protocol_testability(
        &self,
        updates: &[(ProtocolId, u8, Option<u16>)],
    ) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let gate = self.write_guard().await;
        let mut conn = self.connection().await?;
        let mut tx = conn
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?;
        let protocol_ids: Vec<i64> = updates.iter().map(|(id, ..)| id.get()).collect();
        // One UPDATE per distinct verdict, 400 ids per statement (issue 096):
        // the per-row form prepared thousands of statements under the gate.
        for (testability, reason, ids) in verdict_update_groups(updates) {
            let reason = reason.map_or_else(|| "NULL".to_string(), |code| code.to_string());
            for chunk in ids.chunks(400) {
                let list = chunk
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                toasty::sql::query(format!(
                    "UPDATE protocols SET testability = {testability}, reason_code = {reason} \
                     WHERE id IN ({list})"
                ))
                .exec(&mut tx)
                .await?;
            }
        }
        let list = protocol_ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let rows = toasty::sql::query(format!(
            "SELECT DISTINCT endpoint_id FROM profile_stats WHERE protocol_id IN ({list})"
        ))
        .exec(&mut tx)
        .await?;
        let endpoints: Vec<EndpointId> = rows
            .iter()
            .filter_map(|row| match row {
                Value::Record(record) => match record.fields.first() {
                    Some(Value::I64(id)) => Some(EndpointId::new(*id)),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        // The verdict lands here; the rank/link_state refresh is the deferred
        // dirty drain. A feed import flips testability for thousands of
        // protocols, and the old in-transaction refresh reloaded the whole
        // feed under the write lock.
        tx.commit().await?;
        self.mark_endpoint_ranks_dirty(&endpoints);
        // Drain here, off the UI read path: a fresh feed flips testability for
        // every protocol, and the first page read must not run 100+ rank
        // transactions inline. The gate guard must be dropped first.
        drop(gate);
        let _ = self.drain_dirty_ranks().await;
        Ok(())
    }

    /// loaded with the deferred data included; an unloaded struct is rejected
    /// with an error instead of panicking.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn upsert_protocol(&self, p: &Protocol) -> Result<()> {
        if p.config.is_unloaded() {
            return Err(DatabaseError::Generic(
                "upsert_protocol: deferred config not loaded (rebuild the Protocol or load it with config included)"
                    .into(),
            ));
        }
        let db = self;
        let protocol = p.clone();
        retry_on_busy(
            move || {
                let protocol = protocol.clone();
                async move {
                    let mut conn = db.conn().await?;
                    Protocol::upsert_by_id(protocol.id)
                        .sig(protocol.sig)
                        .proto_kind(protocol.proto_kind)
                        .transport(protocol.transport.clone())
                        .security(protocol.security.clone())
                        .config(crate::codec::Bin(protocol.config.get().0.clone()))
                        .on_create(|create| {
                            create
                                .created_at(now_epoch())
                                .testability(protocol.testability)
                                .reason_code(protocol.reason_code)
                        })
                        .exec(&mut conn)
                        .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Insert or update one per-pair link row by its composite key
    /// `(protocol_id, endpoint_id)`.
    ///
    /// Replaces the link's source- and result-state fields (`core_type`,
    /// `last_seen_at`, `latency`, `speed_bps`, `error`,
    /// `traffic`). The activity timestamp (`last_used_at`) is owned by
    /// [`Self::update_last_used`] and is preserved on update.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn upsert_link(&self, s: &ProfileStats) -> Result<()> {
        let db = self;
        let link = s.clone();
        retry_on_busy(
            move || {
                let link = link.clone();
                async move {
                    let endpoint_id = link.endpoint_id;
                    let mut conn = db.conn().await?;
                    ProfileStats::upsert_by_protocol_id_and_endpoint_id(
                        link.protocol_id,
                        link.endpoint_id,
                    )
                    .last_seen_at(link.last_seen_at)
                    .latency(link.latency.clone())
                    .speed_bps(link.speed_bps)
                    .error(link.error.clone())
                    .purge_reason(link.purge_reason)
                    .stab_mask(link.stab_mask)
                    .stab_len(link.stab_len)
                    .traffic(link.traffic)
                    .updated_at(now_epoch())
                    .on_create(|create| create.created_at(now_epoch()))
                    .exec(&mut conn)
                    .await?;
                    // Gated Immediate transaction (issue 125): the scope
                    // delete+insert is never observable, and a concurrent
                    // refresh cannot overwrite this derivation.
                    drop(conn);
                    db.refresh_endpoint_ranks(&[endpoint_id]).await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Apply one patch per row inside a single transaction.
    ///
    /// Each patch carries only the column *groups* that changed (see
    /// [`LinkGroups`]), and the groups decide the statement's `ON CONFLICT`
    /// action, so the two independent writers of a `profile_stats` row — ping
    /// results and the traffic poller — cannot clobber each other's columns:
    /// the groups make the writers disjoint instead of merely sequential.
    ///
    /// One multi-row upsert per (chunk, group shape) replaces one existence
    /// probe plus one `UPDATE` per row: turso has no
    /// `UPDATE … FROM (VALUES …)` (measured 2026-09-16: parse error), so the
    /// per-row form was one statement per link. Measured on a 512-patch window
    /// over the reference feed: 29.0 ms → 10.6 ms.
    ///
    /// One transaction per batch replaces one commit per row — the write-behind
    /// link writer calls this from its flush task, never from the UI task. A row
    /// deleted mid-batch is re-created by its own patch (an upsert inserts what
    /// it cannot update), which is the contract the callers rely on.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn apply_link_patches(&self, patches: &[LinkPatch]) -> Result<usize> {
        if patches.is_empty() {
            return Ok(0);
        }
        // The result writer is the one path whose loss is DATA (a 400-row
        // chunk of probe results), and the 2026-11-20 run lost 226 of them at
        // the old five attempts while background DNS writes held the busy
        // timeout (spec 2026-11-23 T6 / F4). More attempts here, not globally:
        // a background scan may give up sooner than a test result.
        retry_on_busy(|| self.apply_link_patches_once(patches), 8).await
    }

    /// The write half of [`Self::apply_link_patches_once`], scoped to a
    /// transaction the CALLER opened and will commit.
    ///
    /// Split out for [`crate::write_behind::LinkSpec`]: the write-behind driver
    /// owns its transaction (and its retry), so the upsert loop has to be
    /// callable on a borrowed executor rather than opening one of its own.
    /// `now` is the stamp the rows are written with, for the same reason — the
    /// caller's clock is the driver's.
    pub(crate) async fn apply_link_patches_tx(
        tx: &mut impl toasty::Executor,
        patches: &[LinkPatch],
        now: i64,
    ) -> Result<usize> {
        if patches.is_empty() {
            return Ok(0);
        }
        // The `ON CONFLICT` action is per-STATEMENT, so the patches are bucketed
        // by the action they need rather than by their exact bit pattern —
        // `contains` is what decides the columns written, exactly as the
        // per-row form did. The bucket is the presence vector over EVERY group
        // bit (`LinkGroups::ALL`, not a hand-copied 4-bit list: a new group
        // otherwise folds into bucket 0 and its patch is silently skipped by the
        // `DO NOTHING` action — which is what `SEEN` did on 2026-11-20).
        for bucket in 0u8..=LinkGroups::ALL.0 {
            let shape: Vec<&LinkPatch> = patches
                .iter()
                .filter(|p| p.groups == LinkGroups(bucket))
                .collect();
            if shape.is_empty() {
                continue;
            }
            let conflict = link_patch_conflict_sql(LinkGroups(bucket));
            let spec = crate::bulk::BulkSpec {
                prefix: LINK_UPSERT_PREFIX,
                suffix: &conflict,
                cols: 24,
                width: LINK_PREPARED_ROWS,
            };
            let mut sink = crate::bulk::BulkSink::new(&spec);
            for patch in &shape {
                sink.push(&mut *tx, link_values(&patch.link, now)).await?;
            }
            sink.finish(&mut *tx).await?;
        }

        Ok(patches.len())
    }

    async fn apply_link_patches_once(&self, patches: &[LinkPatch]) -> Result<usize> {
        if patches.is_empty() {
            return Ok(0);
        }
        let _gate = self.write_guard().await;
        let mut conn = self.conn().await?;
        let now = now_epoch();
        let mut tx = conn
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?;

        // Since schema v25 the FK refuses a link whose endpoint is gone, and
        // one such patch would fail the whole batch. Drop them up front: the
        // write-behind drops them per window for the same reason (issue 020).
        let ids: Vec<EndpointId> = patches.iter().map(|p| p.link.endpoint_id).collect();
        let live = Self::existing_endpoint_ids(&mut tx, &ids).await?;
        let patches: Vec<LinkPatch> = patches
            .iter()
            .filter(|patch| live.contains(&patch.link.endpoint_id))
            .cloned()
            .collect();

        let mut touched: Vec<EndpointId> = patches.iter().map(|p| p.link.endpoint_id).collect();
        touched.sort_unstable();
        touched.dedup();

        if !patches.is_empty() {
            Self::apply_link_patches_tx(&mut tx, &patches, now).await?;
            // Backstop for a file whose v25 constraint has not been applied:
            // an orphan link cannot exist once it has, but the sweep is cheap
            // and the same statement the purge runs.
            Self::sweep_orphan_links_for(&mut tx, &touched).await?;
        }
        tx.commit().await?;

        // Derived state: the patched endpoints' ordering keys follow their
        // links. Its own immediate transaction under the same gate; a failure
        // leaves the source rows committed (a page drain retries).
        if !touched.is_empty() {
            let mut tx = conn
                .transaction_builder()
                .mode(TransactionMode::Immediate)
                .begin()
                .await?;
            match crate::endpoint_rank::refresh(&mut tx, &touched).await {
                Ok(_) => tx.commit().await?,
                Err(e) => {
                    tracing::warn!(target: "leas_db", "endpoint_rank refresh: {e}");
                    self.mark_endpoint_ranks_dirty(&touched);
                }
            }
        }
        Ok(patches.len())
    }

    /// The ids from `ids` that still have an `endpoints` row, in one statement.
    async fn existing_endpoint_ids(
        tx: &mut impl toasty::Executor,
        ids: &[EndpointId],
    ) -> Result<Vec<EndpointId>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut unique: Vec<i64> = ids.iter().map(|id| id.get()).collect();
        unique.sort_unstable();
        unique.dedup();
        let list = unique
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let rows = toasty::sql::query(format!("SELECT id FROM endpoints WHERE id IN ({list})"))
            .exec(tx)
            .await?;
        Ok(rows
            .iter()
            .filter_map(|row| match row {
                toasty_core::stmt::Value::Record(record) => record.fields.first().cloned(),
                _ => None,
            })
            .filter_map(|value| match value {
                toasty_core::stmt::Value::I64(id) => Some(EndpointId::new(id)),
                _ => None,
            })
            .collect())
    }

    /// Insert or update one endpoint↔group link by its composite key
    /// `(endpoint_id, group_id)`.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn upsert_endpoint_group_link(&self, eg: &EndpointGroup) -> Result<()> {
        let db = self;
        let edge = eg.clone();
        retry_on_busy(
            move || {
                let edge = edge.clone();
                async move {
                    let mut conn = db.conn().await?;
                    EndpointGroup::upsert_by_endpoint_id_and_group_id(
                        edge.endpoint_id,
                        edge.group_id.clone(),
                    )
                    .last_seen_at(edge.last_seen_at)
                    .sort_order(edge.sort_order)
                    .exec(&mut conn)
                    .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Insert or update one group by id (replaces `insert_group` +
    /// `update_group`).
    pub async fn upsert_group(&self, g: &Group) -> Result<()> {
        let db = self;
        let group = g.clone();
        retry_on_busy(
            move || {
                let group = group.clone();
                async move {
                    let mut conn = db.conn().await?;
                    Group::upsert_by_id(group.id.clone())
                        .name(group.name.clone())
                        .url(group.url.clone())
                        .enabled(group.enabled)
                        .user_agent(group.user_agent.clone())
                        .convert_target(group.convert_target)
                        .sort_order(group.sort_order)
                        .last_refreshed(group.last_refreshed)
                        .status(group.status)
                        .error_message(group.error_message.clone())
                        .refresh_interval(group.refresh_interval)
                        .exec(&mut conn)
                        .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    // ── Activity ─────────────────────────────────────────────────────────

    /// Record the USER'S INTENT to use a link: sets `last_used_at` only.
    ///
    /// `last_seen_at` is the liveness clock ("the source listed it, or the
    /// client proved it"), and connect initiation is not proof — the tunnel
    /// may never come up. The proof write is [`Self::record_link_alive`],
    /// issued when the session reports `Connected` (spec 2026-11-23 T11).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn update_last_used(
        &self,
        protocol_id: ProtocolId,
        endpoint_id: EndpointId,
        at: i64,
    ) -> Result<()> {
        let db = self;
        retry_on_busy(
            move || async move {
                let mut conn = db.conn().await?;
                ProfileStats::filter_by_protocol_id_and_endpoint_id(protocol_id, endpoint_id)
                    .update()
                    .last_used_at(Some(at))
                    .exec(&mut conn)
                    .await?;
                // `last_used` is a claim writer: the endpoint's band may move
                // out of Purgatory without a result flush.
                drop(conn);
                db.refresh_endpoint_ranks(&[endpoint_id]).await?;
                Ok(())
            },
            5,
        )
        .await
    }

    /// Record CLIENT PROOF that a link is alive: a session built on it, or a
    /// data-carrying probe result. Moves `last_seen_at` (the purge/band
    /// clock) and refreshes the derived ordering keys.
    ///
    /// The stamp is written with the plain typed update rather than
    /// `LinkGroups::SEEN`'s raw `MAX`; a connect proof racing a probe result
    /// can move the value by the seconds between them, which changes no
    /// decision the clock feeds.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn record_link_alive(
        &self,
        protocol_id: ProtocolId,
        endpoint_id: EndpointId,
        at: i64,
    ) -> Result<()> {
        let db = self;
        retry_on_busy(
            move || async move {
                let mut conn = db.conn().await?;
                ProfileStats::filter_by_protocol_id_and_endpoint_id(protocol_id, endpoint_id)
                    .update()
                    .last_seen_at(at)
                    .exec(&mut conn)
                    .await?;
                drop(conn);
                db.refresh_endpoint_ranks(&[endpoint_id]).await?;
                Ok(())
            },
            5,
        )
        .await
    }

    /// Persist the DNS resolution of an endpoint host: its address set
    /// (`endpoint_ip`) and `resolved_at`. Survives launches so the TUI does not
    /// re-resolve DNS hosts on startup. Retried on write contention (the
    /// enrichment pipeline resolves many endpoints concurrently), as the old
    /// code did.
    ///
    /// "Has an address" is part of the ordering law (decision 16 tier 5); the
    /// rank keys are deferred to the dirty drain, so the DNS-unresolved band
    /// moves at the next page read, not in this transaction.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn update_endpoint_resolution(
        &self,
        endpoint_id: EndpointId,
        ips: Vec<std::net::IpAddr>,
        at: i64,
    ) -> Result<()> {
        let db = self;
        retry_on_busy(
            move || {
                let ips = ips.clone();
                async move {
                    let _gate = db.write_guard().await;
                    let mut conn = db.conn().await?;
                    let mut tx = conn
                        .transaction_builder()
                        .mode(TransactionMode::Immediate)
                        .begin()
                        .await?;
                    Endpoint::filter_by_id(endpoint_id)
                        .update()
                        .resolved_at(Some(at))
                        .exec(&mut tx)
                        .await?;
                    crate::endpoint_ip::replace(&mut tx, endpoint_id, &ips).await?;
                    tx.commit().await?;
                    // Rank derives from "has an address"; the page-time drain
                    // and the chunked resolution path own the refresh.
                    db.mark_endpoint_ranks_dirty(&[endpoint_id]);
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Write a batch of DNS resolutions: `resolved_at`, the address set, and
    /// the rank keys of every endpoint in one transaction per
    /// [`RESOLUTION_CHUNK`] rows.
    ///
    /// The per-endpoint form is one transaction EACH, and the enrichment
    /// flush calls it once per endpoint — 65 k endpoints × several statements
    /// was the import's write volume against the same single-writer WAL the
    /// UI reads through (2026-11-24 audit G2). Chunked so one statement
    /// cannot hold the connection for a whole page of resolutions.
    ///
    /// Re-running a chunk after a busy retry is idempotent: `resolved_at` is
    /// absolute and [`crate::endpoint_ip::replace`] replaces the set.
    ///
    /// The retry lives INSIDE the loop (issue 069): a busy chunk retries only
    /// its own rows, so a chunk that already committed is never written again.
    /// Every chunk's ladder shares ONE batch deadline (issue 070), so N
    /// contended chunks cannot each spend a full budget — the batch still
    /// stops at the bound, and a chunk whose first attempt starts after the
    /// deadline gets exactly one attempt.
    ///
    /// A failing chunk does NOT abort the rest (the per-endpoint loop it
    /// replaces isolated failures per endpoint): each chunk commits on its
    /// own, a failed one is logged, and one error is returned once the batch
    /// is done so the caller still sees the failure — the first BUSY error if
    /// any chunk hit one, else the first error.
    ///
    /// # Errors
    ///
    /// [`DatabaseError`] (first busy, else first) when any chunk fails; the
    /// other chunks' rows stay committed.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn update_endpoint_resolutions(
        &self,
        rows: &[(EndpointId, Vec<std::net::IpAddr>, i64)],
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let db = self;
        let rows = rows.to_vec();
        let deadline = tokio::time::Instant::now() + crate::retry::busy_retry_budget();
        let mut first_err: Option<DatabaseError> = None;
        let mut busy_err: Option<DatabaseError> = None;
        for chunk in rows.chunks(RESOLUTION_CHUNK) {
            // Check the connection out per chunk, not per batch: a long flush
            // must not hold one pooled connection for its whole run while the
            // plan read waits.
            let result = crate::retry::retry_on_busy_until(
                || async move {
                    let _gate = db.write_guard().await;
                    let mut conn = db.conn().await?;
                    Self::write_resolution_chunk(&mut conn, chunk).await
                },
                5,
                deadline,
            )
            .await;
            if let Err(err) = result {
                tracing::warn!(
                    target: "leas_db",
                    "resolution chunk of {} endpoint(s) failed: {err}",
                    chunk.len()
                );
                // A busy error is what a caller may retry, so it must win over
                // an earlier non-busy one.
                if crate::is_busy_error(&err) {
                    busy_err.get_or_insert(err);
                } else {
                    first_err.get_or_insert(err);
                }
            }
        }
        busy_err.or(first_err).map_or(Ok(()), Err)
    }

    /// One chunk of [`Self::update_endpoint_resolutions`] in its own
    /// transaction: the stamp, the address set, and the rank keys move
    /// together, or none of them do.
    ///
    /// Endpoints a delete removed between the flush's read and this write are
    /// skipped: since schema v25 the address insert would otherwise fail the
    /// FK and drop the chunk's other, live resolutions with it (issues 020 +
    /// 068). The existence read is one statement per chunk, not per endpoint.
    async fn write_resolution_chunk(
        conn: &mut toasty::Connection,
        chunk: &[(EndpointId, Vec<std::net::IpAddr>, i64)],
    ) -> Result<()> {
        #[cfg(test)]
        if let Some(err) = tests::resolution_injection::inject(chunk) {
            return Err(err);
        }
        let mut tx = conn
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?;
        let live = Self::live_endpoint_ids(&mut tx, chunk).await?;
        let mut ids = Vec::with_capacity(chunk.len());
        for (endpoint_id, ips, at) in chunk {
            if !live.contains(endpoint_id) {
                continue;
            }
            Endpoint::filter_by_id(*endpoint_id)
                .update()
                .resolved_at(Some(*at))
                .exec(&mut tx)
                .await?;
            crate::endpoint_ip::replace(&mut tx, *endpoint_id, ips).await?;
            ids.push(*endpoint_id);
        }
        crate::endpoint_rank::refresh(&mut tx, &ids).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The subset of a resolution chunk whose endpoints still exist.
    async fn live_endpoint_ids(
        tx: &mut impl toasty::Executor,
        chunk: &[(EndpointId, Vec<std::net::IpAddr>, i64)],
    ) -> Result<Vec<EndpointId>> {
        let ids: Vec<EndpointId> = chunk.iter().map(|(id, _, _)| *id).collect();
        Self::existing_endpoint_ids(tx, &ids).await
    }

    /// The persisted resolved addresses of `ids` with their stored countries.
    ///
    /// The enrichment seed's read: an address that already carries a country
    /// needs no mmdb walk.
    ///
    /// # Errors
    ///
    /// [`DatabaseError`] when the read fails.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn endpoint_resolutions(
        &self,
        ids: &[EndpointId],
    ) -> Result<std::collections::HashMap<EndpointId, Vec<ResolvedAddress>>> {
        let mut conn = self.conn().await?;
        crate::endpoint_ip::load_resolved(&mut conn, ids).await
    }

    /// Record the country of one resolved address (the mmdb lookup's write).
    ///
    /// # Errors
    ///
    /// [`DatabaseError`] when the write fails.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn set_endpoint_ip_country(
        &self,
        endpoint_id: EndpointId,
        ip: std::net::IpAddr,
        iso: &str,
    ) -> Result<()> {
        let db = self;
        let iso = iso.to_string();
        retry_on_busy(
            move || {
                let iso = iso.clone();
                async move {
                    let mut conn = db.conn().await?;
                    let mut tx = conn.transaction().await?;
                    crate::endpoint_ip::set_countries_bulk(
                        &mut tx,
                        &[(endpoint_id, ip, iso.clone())],
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Persist resolved-address countries for a whole page in ONE transaction.
    ///
    /// `set_endpoint_ip_country` takes its own connection and commit per call
    /// (~4.2 ms per FULL commit, `docs/database.md`), and the import's 500-URL
    /// chunk commits contend with it (`database is locked` → `retry_on_busy`).
    /// The page seed writes a page at a time instead.
    ///
    /// # Errors
    ///
    /// [`DatabaseError`] when the write fails.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn set_endpoint_ip_countries(
        &self,
        rows: &[(EndpointId, std::net::IpAddr, String)],
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let db = self;
        retry_on_busy(
            move || async move {
                let _gate = db.write_guard().await;
                let mut conn = db.conn().await?;
                let mut tx = conn
                    .transaction_builder()
                    .mode(TransactionMode::Immediate)
                    .begin()
                    .await?;
                // A geo window can race an endpoint delete (schema 25 has a
                // real FK). Filter the PUBLIC batch here, before the bulk
                // statement: one stale id must not abort the live rows. The
                // write-behind path stays unguarded — its per-patch FK
                // fallback already drops a dead country row.
                let ids: Vec<EndpointId> = rows.iter().map(|(id, _, _)| *id).collect();
                let live: std::collections::HashSet<EndpointId> =
                    Self::existing_endpoint_ids(&mut tx, &ids)
                        .await?
                        .into_iter()
                        .collect();
                let live_rows: Vec<(EndpointId, std::net::IpAddr, String)> = rows
                    .iter()
                    .filter(|(id, _, _)| live.contains(id))
                    .cloned()
                    .collect();
                if live_rows.is_empty() {
                    return Ok(());
                }
                set_endpoint_ip_countries_once(&mut tx, &live_rows).await?;
                tx.commit().await?;
                Ok(())
            },
            5,
        )
        .await
    }

    /// Set or clear (`None`) the manual protocol override of an endpoint — the old `set_protocol_override` + `clear_protocol_override` merged.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn set_manual_override(
        &self,
        endpoint_id: EndpointId,
        protocol_id: Option<ProtocolId>,
    ) -> Result<()> {
        let db = self;
        retry_on_busy(
            move || async move {
                let mut conn = db.conn().await?;
                Endpoint::filter_by_id(endpoint_id)
                    .update()
                    .manual_protocol_override(protocol_id)
                    .exec(&mut conn)
                    .await?;
                drop(conn);
                db.refresh_endpoint_ranks(&[endpoint_id]).await?;
                Ok(())
            },
            5,
        )
        .await
    }

    // ── Purge / delete ───────────────────────────────────────────────────

    /// Endpoints SCANNED per keyset window of the never-observed sweep. The
    /// window bounds scanned probes per statement (2026-12-12 T2): the old
    /// `LIMIT` counted *candidates*, so at steady state (candidates rare)
    /// one statement still walked nearly the whole `endpoints` table —
    /// 176 s loaded in the 2026-12-11 export against 148 ms idle. A page is
    /// short enough that one statement cannot hold a pool connection for
    /// minutes behind a batch's writers (the 2026-11-20 run measured
    /// 143.7 s on the unpaged form against a 0.36 s cold cost).
    const SWEEP_PAGE: usize = 2_000;

    /// One keyset page of the never-observed candidates after `after`.
    ///
    /// All-links staleness: an endpoint whose EVERY link is older than the
    /// cutoff (De-Morgan of the old `.all(last_seen < cutoff)`; vacuously true
    /// for a linkless endpoint, so orphans are reclaimed too). This is
    /// deliberately NOT the page's live-only `band`: a fresh-but-purged link (a
    /// subscription re-listed it) must keep its endpoint alive, which a
    /// live-only `rank_newest_seen` would not (ADR 0006 / view-band spec
    /// §3.5). Raw because toasty's `.all()` quantifier compiled to a
    /// whole-table projection (145 ms, dump-3.log); this is an indexed
    /// NOT EXISTS on `profile_stats.last_seen_at`.
    async fn never_observed_window(
        conn: &mut toasty::Connection,
        cutoff: i64,
        after: i64,
        scan: usize,
    ) -> Result<(Vec<EndpointId>, i64, bool)> {
        debug_assert!(scan > 0);
        let rows = toasty::sql::query(format!(
            "SELECT id FROM endpoints WHERE id > {after} ORDER BY id LIMIT {scan}"
        ))
        .exec(&mut *conn)
        .await?;
        let window: Vec<i64> = rows
            .iter()
            .filter_map(|row| match row {
                toasty_core::stmt::Value::Record(record) => record.fields.first().cloned(),
                _ => None,
            })
            .filter_map(|value| match value {
                toasty_core::stmt::Value::I64(id) => Some(id),
                _ => None,
            })
            .collect();
        let Some(tail) = window.last().copied() else {
            return Ok((Vec::new(), after, true));
        };
        let exhausted = window.len() < scan;
        let list = window
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let rows = toasty::sql::query(format!(
            "SELECT e.id FROM endpoints e WHERE e.id IN ({list}) AND NOT EXISTS \
             (SELECT 1 FROM profile_stats p WHERE p.endpoint_id = e.id \
             AND p.last_seen_at >= {cutoff}) ORDER BY e.id"
        ))
        .exec(&mut *conn)
        .await?;
        let candidates = rows
            .iter()
            .filter_map(|row| match row {
                toasty_core::stmt::Value::Record(record) => record.fields.first().cloned(),
                _ => None,
            })
            .filter_map(|value| match value {
                toasty_core::stmt::Value::I64(id) => Some(EndpointId::new(id)),
                _ => None,
            })
            .collect();
        Ok((candidates, tail, exhausted))
    }

    /// The keyset-paged candidate scan behind the test seam; production pages
    /// directly so the scan and the write share one page size (issue 042).
    #[cfg(test)]
    async fn never_observed_candidates_paged(
        conn: &mut toasty::Connection,
        cutoff: i64,
        page: usize,
    ) -> Result<Vec<EndpointId>> {
        let mut out: Vec<EndpointId> = Vec::new();
        let mut last = i64::MIN;
        loop {
            let (ids, scanned_to, exhausted) =
                Self::never_observed_window(conn, cutoff, last, page).await?;
            last = scanned_to;
            out.extend(ids);
            if exhausted {
                break;
            }
        }
        Ok(out)
    }

    /// Purge endpoints where EVERY link's `last_seen_at < cutoff` — the old
    /// `COALESCE(MAX(p.last_seen_at), 0) < cutoff` predicate, including
    /// linkless endpoints (`links().all(...)` is vacuously true for them).
    /// Returns the number of deleted endpoints.
    ///
    /// Cascade, ONE PAGE PER TRANSACTION (issue 042): the endpoints'
    /// `endpoint_groups` links, their `profile_stats` links, then the endpoints
    /// themselves, then orphan `protocol` rows (those left with zero links).
    /// Paging the WRITE is what keeps a large stale set from compiling
    /// megabyte-scale `IN (…)` statements while holding the single writer — the
    /// scan was paged for the same reason, and the re-check predicate is per id,
    /// so each page sees exactly the rows the all-at-once form would.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn purge_expired(&self, cutoff: i64) -> Result<usize> {
        retry_on_busy(|| self.purge_expired_once(cutoff), 5).await
    }

    async fn purge_expired_once(&self, cutoff: i64) -> Result<usize> {
        Ok(self.purge_expired_pages(cutoff, Self::SWEEP_PAGE).await?.0)
    }

    /// [`Self::purge_expired_once`] with the page size exposed, returning
    /// `(endpoints deleted, page transactions)` so a test can pin that the
    /// write is paged rather than accumulated into one transaction.
    async fn purge_expired_pages(&self, cutoff: i64, page: usize) -> Result<(usize, usize)> {
        // The CANDIDATE scan runs OUTSIDE the transaction: inside one it turned
        // a read-only full-table walk into a write-lock hold (3,098 ms on
        // 74,014 endpoints, 2026-10-01), so every other writer waited behind a
        // three-second "read". The scan connection is released before the gate
        // is taken, keeping the writer order gate -> conn.
        let mut last = i64::MIN;
        let mut deleted = 0usize;
        let mut transactions = 0usize;
        loop {
            let (candidates, scanned_to, exhausted) = {
                let mut conn = self.conn().await?;
                Self::never_observed_window(&mut conn, cutoff, last, page).await?
            };
            // Advance by SCANNED id, not last candidate: a window with no
            // candidates still moves the keyset, and `exhausted` (short
            // window) is the only end condition — the old candidate-`LIMIT`
            // form could also stop after a full candidate page mid-table and
            // resume correctly, this form stops only at the table tail.
            last = scanned_to;
            if !candidates.is_empty() {
                deleted += self.purge_candidates_page(cutoff, &candidates).await?;
                transactions += 1;
            }
            if exhausted {
                break;
            }
        }
        Ok((deleted, transactions))
    }

    /// Re-check and cascade ONE page of purge candidates in its own
    /// transaction. Returns the number of endpoints actually deleted.
    async fn purge_candidates_page(&self, cutoff: i64, candidates: &[EndpointId]) -> Result<usize> {
        let _gate = self.write_guard().await;
        let mut conn = self.conn().await?;
        // Race, and why the re-check is here: an endpoint that gains a link
        // between the page scan and this delete would otherwise be deleted with
        // a live link.
        let mut tx = conn
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?;
        // Ids are inlined as literals, the convention every other raw statement
        // in this crate uses (a bound parameter per id costs ~0.8 ms).
        let id_list = candidates
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join(",");
        let live = toasty::sql::query(format!(
            "SELECT e.id FROM endpoints e WHERE e.id IN ({id_list}) AND NOT EXISTS \
             (SELECT 1 FROM profile_stats p WHERE p.endpoint_id = e.id \
             AND p.last_seen_at >= {cutoff})"
        ))
        .exec(&mut tx)
        .await?;
        let ids: Vec<EndpointId> = live
            .iter()
            .filter_map(|row| match row {
                toasty_core::stmt::Value::Record(record) => record.fields.first().cloned(),
                _ => None,
            })
            .filter_map(|value| match value {
                toasty_core::stmt::Value::I64(id) => Some(EndpointId::new(id)),
                _ => None,
            })
            .collect();
        let count = ids.len();
        if count > 0 {
            EndpointGroup::filter(toasty::stmt::in_list(
                EndpointGroup::fields().endpoint_id(),
                ids.clone(),
            ))
            .delete()
            .exec(&mut tx)
            .await?;
            ProfileStats::filter(toasty::stmt::in_list(
                ProfileStats::fields().endpoint_id(),
                ids.clone(),
            ))
            .delete()
            .exec(&mut tx)
            .await?;
            // The sweep is a backstop for a file whose v25 FK has not been
            // applied yet (an open that died before the migration) and for a
            // child row a concurrent writer slipped in before the constraint
            // existed. With the FK it deletes nothing.
            toasty::sql::statement(
                "DELETE FROM profile_stats WHERE NOT EXISTS \
                 (SELECT 1 FROM endpoints e WHERE e.id = profile_stats.endpoint_id)",
            )
            .exec(&mut tx)
            .await?;
            Self::purge_orphan_protocols(&mut tx).await?;
            crate::endpoint_ip::delete_for(&mut tx, &ids).await?;
            Endpoint::filter(toasty::stmt::in_list(Endpoint::fields().id(), ids.clone()))
                .delete()
                .exec(&mut tx)
                .await?;
            // The page drives from `endpoint_rank`: drop the keys of the rows
            // whose links just went away, or the tab would list them again.
            crate::endpoint_rank::prune(&mut tx, &ids).await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    /// Delete an endpoint and cascade: its `profile_stats` links, its
    /// `endpoint_groups` links, the endpoint row, then orphan `protocol`
    /// rows (those whose last link just died). One transaction.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn delete_endpoint(&self, endpoint_id: EndpointId) -> Result<()> {
        self.delete_endpoints(&[endpoint_id]).await.map(|_| ())
    }

    /// Delete several endpoints and cascade, in ONE transaction.
    ///
    /// The per-endpoint path ([`Self::delete_endpoint`]) opens a transaction,
    /// scans for orphan protocols and prunes rank keys per endpoint; a bulk
    /// delete ("remove failed servers" over a whole page) did all of that N
    /// times. Returns the number of endpoints deleted.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn delete_endpoints(&self, endpoint_ids: &[EndpointId]) -> Result<usize> {
        if endpoint_ids.is_empty() {
            return Ok(0);
        }
        retry_on_busy(|| self.delete_endpoints_once(endpoint_ids), 5).await
    }

    async fn delete_endpoints_once(&self, endpoint_ids: &[EndpointId]) -> Result<usize> {
        if endpoint_ids.is_empty() {
            return Ok(0);
        }
        let _gate = self.write_guard().await;
        let mut conn = self.conn().await?;
        let mut tx = conn
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?;

        EndpointGroup::filter(toasty::stmt::in_list(
            EndpointGroup::fields().endpoint_id(),
            endpoint_ids.to_vec(),
        ))
        .delete()
        .exec(&mut tx)
        .await?;
        ProfileStats::filter(toasty::stmt::in_list(
            ProfileStats::fields().endpoint_id(),
            endpoint_ids.to_vec(),
        ))
        .delete()
        .exec(&mut tx)
        .await?;
        Self::purge_orphan_protocols(&mut tx).await?;
        crate::endpoint_ip::delete_for(&mut tx, endpoint_ids).await?;
        Endpoint::filter(toasty::stmt::in_list(
            Endpoint::fields().id(),
            endpoint_ids.to_vec(),
        ))
        .delete()
        .exec(&mut tx)
        .await?;
        // A link staged for one of these endpoints between the two deletes
        // would orphan here; the delete path runs the same anti-join as the
        // purge (review, 2026-11-23).
        toasty::sql::statement(
            "DELETE FROM profile_stats WHERE NOT EXISTS \
             (SELECT 1 FROM endpoints e WHERE e.id = profile_stats.endpoint_id)",
        )
        .exec(&mut tx)
        .await?;
        Self::purge_orphan_protocols(&mut tx).await?;
        crate::endpoint_rank::prune(&mut tx, endpoint_ids).await?;
        tx.commit().await?;
        Ok(endpoint_ids.len())
    }

    /// Remove all endpoint↔group links for `group_id` (the old `clear_group`),
    /// returning the number of links removed. Endpoints and their links stay.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn clear_group_endpoints(&self, group_id: &str) -> Result<usize> {
        let db = self;
        let group_id = group_id.to_owned();
        retry_on_busy(
            move || {
                let group_id = group_id.clone();
                async move {
                    let mut conn = db.conn().await?;
                    let rows: Vec<EndpointGroup> =
                        EndpointGroup::filter(EndpointGroup::fields().group_id().eq(&group_id))
                            .exec(&mut conn)
                            .await?;
                    let count = rows.len();
                    EndpointGroup::filter(EndpointGroup::fields().group_id().eq(&group_id))
                        .delete()
                        .exec(&mut conn)
                        .await?;
                    Ok(count)
                }
            },
            5,
        )
        .await
    }

    /// Delete a group: its `endpoint_groups` links, then the group row.
    /// One transaction.
    ///
    /// Note: the old `delete_group` also purged endpoints of this group that
    /// no longer belonged to ANY group. The typed model keeps group-less
    /// endpoints (the All view shows them, and `clear_group_endpoints`
    /// unlinks without deleting) — endpoint cleanup is left to
    /// [`Self::purge_expired`] by staleness, so deleting a group never
    /// silently destroys endpoints.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn delete_group(&self, group_id: &str) -> Result<()> {
        retry_on_busy(|| self.delete_group_once(group_id), 5).await
    }

    async fn delete_group_once(&self, group_id: &str) -> Result<()> {
        let _gate = self.write_guard().await;
        let mut conn = self.conn().await?;
        let mut tx = conn
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?;

        EndpointGroup::filter(EndpointGroup::fields().group_id().eq(group_id))
            .delete()
            .exec(&mut tx)
            .await?;
        Group::filter_by_id(group_id.to_string())
            .delete()
            .exec(&mut tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    // ── DNS sources and resolvers ───────────────────────────────────────

    /// Inserts `source` when the table is empty (the built-in seed). Returns
    /// whether it inserted.
    pub async fn seed_dns_source_if_empty(&self, source: &DnsSource) -> Result<bool> {
        let db = self;
        let source = source.clone();
        retry_on_busy(
            move || {
                let source = source.clone();
                async move {
                    let mut conn = db.conn().await?;
                    let existing: Vec<DnsSource> = DnsSource::all().exec(&mut conn).await?;
                    if !existing.is_empty() {
                        return Ok(false);
                    }
                    DnsSource::create()
                        .id(source.id.clone())
                        .name(source.name.clone())
                        .url(source.url.clone())
                        .enabled(source.enabled)
                        .user_agent(source.user_agent.clone())
                        .sort_order(source.sort_order)
                        .last_refreshed(source.last_refreshed)
                        .status(source.status)
                        .error_message(source.error_message.clone())
                        .refresh_interval(source.refresh_interval)
                        .exec(&mut conn)
                        .await?;
                    Ok(true)
                }
            },
            5,
        )
        .await
    }

    /// All DNS sources, in display order.
    pub async fn list_dns_sources(&self) -> Result<Vec<DnsSource>> {
        let mut conn = self.conn().await?;
        Ok(DnsSource::all()
            .order_by(DnsSource::fields().sort_order().asc())
            .exec(&mut conn)
            .await?)
    }

    /// Enabled sources whose stored refresh interval has elapsed (issue 091).
    /// `refresh_interval` is minutes; a row written before the column existed
    /// keeps the 7-day default. A zero interval is clamped to one minute so a
    /// pasted `0s` cannot refetch on every tick.
    pub async fn get_dns_sources_due_update(&self) -> Result<Vec<DnsSource>> {
        let mut conn = self.conn().await?;
        let now = now_epoch();
        let sources: Vec<DnsSource> = DnsSource::filter(DnsSource::fields().enabled().eq(true))
            .order_by(DnsSource::fields().sort_order().asc())
            .exec(&mut conn)
            .await?;
        Ok(sources
            .into_iter()
            .filter(|source| {
                source.last_refreshed.is_none_or(|last| {
                    let interval = source.refresh_interval.unwrap_or(7 * 24 * 60).max(1) * 60;
                    last.saturating_add(interval) < now
                })
            })
            .collect())
    }

    pub async fn upsert_dns_source(&self, source: &DnsSource) -> Result<()> {
        let db = self;
        let source = source.clone();
        retry_on_busy(
            move || {
                let source = source.clone();
                async move {
                    let mut conn = db.conn().await?;
                    DnsSource::upsert_by_id(source.id.clone())
                        .name(source.name.clone())
                        .url(source.url.clone())
                        .enabled(source.enabled)
                        .user_agent(source.user_agent.clone())
                        .sort_order(source.sort_order)
                        .last_refreshed(source.last_refreshed)
                        .status(source.status)
                        .error_message(source.error_message.clone())
                        .refresh_interval(source.refresh_interval)
                        .exec(&mut conn)
                        .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Records a refresh outcome on an EXISTING source. Update-only: a source
    /// deleted while the fetch ran is not re-created by the status write.
    pub async fn update_dns_source_status(
        &self,
        source_id: &str,
        last_refreshed: i64,
        status: GroupStatus,
        error: Option<String>,
    ) -> Result<()> {
        let db = self;
        let source_id = source_id.to_string();
        retry_on_busy(
            move || {
                let source_id = source_id.clone();
                let error = error.clone();
                async move {
                    let mut conn = db.conn().await?;
                    DnsSource::filter_by_id(source_id)
                        .update()
                        .last_refreshed(Some(last_refreshed))
                        .status(Some(status))
                        .error_message(error)
                        .exec(&mut conn)
                        .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Deletes a source and its links; a resolver another source still lists
    /// survives, a resolver with no link left is removed.
    pub async fn delete_dns_source(&self, source_id: &str) -> Result<()> {
        retry_on_busy(|| self.delete_dns_source_once(source_id), 5).await
    }

    async fn delete_dns_source_once(&self, source_id: &str) -> Result<()> {
        let _gate = self.write_guard().await;
        let mut conn = self.conn().await?;
        let mut tx = conn
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?;
        DnsSourceResolver::filter_by_source_id(source_id.to_string())
            .delete()
            .exec(&mut tx)
            .await?;
        DnsSource::filter_by_id(source_id.to_string())
            .delete()
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Self::sweep_orphan_resolvers(&mut conn).await
    }

    /// Applies one source's parsed candidates.
    ///
    /// A resolver is unique by stamp and its measurement columns are never
    /// written here, so refreshing a source costs no retest (spec D4). Links
    /// are added before removed, so a crash cannot leave a resolver unlinked.
    pub async fn refresh_source_links(
        &self,
        source_id: &str,
        candidates: &[DnsCandidateRow],
    ) -> Result<()> {
        let db = self;
        let source_id = source_id.to_string();
        let candidates = candidates.to_vec();
        retry_on_busy(
            move || {
                let source_id = source_id.clone();
                let candidates = candidates.clone();
                async move {
                    let _gate = db.write_guard().await;
                    let mut conn = db.conn().await?;
                    // One Immediate transaction: resolver inserts, the link
                    // rewrite and the orphan sweep are one unit, so two
                    // overlapping refreshes serialize instead of deleting each
                    // other's just-inserted resolver between the insert and its
                    // link.
                    let mut tx = conn
                        .transaction_builder()
                        .mode(TransactionMode::Immediate)
                        .begin()
                        .await?;
                    // A source deleted while its fetch ran must not be
                    // resurrected by its links.
                    let exists = DnsSource::filter_by_id(source_id.clone())
                        .first()
                        .exec(&mut tx)
                        .await?
                        .is_some();
                    if !exists {
                        tx.commit().await?;
                        return Ok(());
                    }
                    let existing: Vec<DnsResolver> = DnsResolver::all().exec(&mut tx).await?;
                    let mut known: std::collections::HashMap<String, DnsResolver> = existing
                        .into_iter()
                        .map(|row| (row.stamp.clone(), row))
                        .collect();
                    for candidate in &candidates {
                        if let Some(stored) = known.remove(&candidate.stamp) {
                            // A parser change can move the display endpoint; the
                            // measurement stands until the next test (D4).
                            if stored.protocol != candidate.protocol
                                || stored.host != candidate.host
                                || stored.port != i64::from(candidate.port)
                            {
                                DnsResolver::filter_by_stamp(candidate.stamp.clone())
                                    .update()
                                    .protocol(candidate.protocol.clone())
                                    .host(candidate.host.clone())
                                    .port(i64::from(candidate.port))
                                    .exec(&mut tx)
                                    .await?;
                            }
                            continue;
                        }
                        DnsResolver::create()
                            .stamp(candidate.stamp.clone())
                            .protocol(candidate.protocol.clone())
                            .host(candidate.host.clone())
                            .port(i64::from(candidate.port))
                            .latency_ms(None)
                            .status(ResolverStatus::Unchecked)
                            .error(None)
                            .checked_at(None)
                            .enabled(true)
                            .exec(&mut tx)
                            .await?;
                    }
                    let links: Vec<DnsSourceResolver> =
                        DnsSourceResolver::filter_by_source_id(source_id.clone())
                            .exec(&mut tx)
                            .await?;
                    let old: std::collections::HashSet<String> =
                        links.into_iter().map(|link| link.stamp).collect();
                    let wanted: std::collections::HashSet<&str> =
                        candidates.iter().map(|c| c.stamp.as_str()).collect();
                    for candidate in &candidates {
                        if !old.contains(&candidate.stamp) {
                            DnsSourceResolver::create()
                                .source_id(source_id.clone())
                                .stamp(candidate.stamp.clone())
                                .exec(&mut tx)
                                .await?;
                        }
                    }
                    for stamp in &old {
                        if !wanted.contains(stamp.as_str()) {
                            DnsSourceResolver::filter_by_source_id_and_stamp(
                                source_id.clone(),
                                stamp.clone(),
                            )
                            .delete()
                            .exec(&mut tx)
                            .await?;
                        }
                    }
                    Self::sweep_orphan_resolvers(&mut tx).await?;
                    tx.commit().await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// Deletes resolvers no source links to. Called after a link set changes;
    /// takes an executor so it runs inside the refresh's transaction.
    async fn sweep_orphan_resolvers(conn: &mut impl toasty::Executor) -> Result<()> {
        let links: Vec<DnsSourceResolver> = DnsSourceResolver::all().exec(&mut *conn).await?;
        let live: std::collections::HashSet<String> =
            links.into_iter().map(|link| link.stamp).collect();
        let resolvers: Vec<DnsResolver> = DnsResolver::all().exec(&mut *conn).await?;
        for resolver in resolvers {
            if !live.contains(&resolver.stamp) {
                DnsResolver::filter_by_stamp(resolver.stamp)
                    .delete()
                    .exec(&mut *conn)
                    .await?;
            }
        }
        Ok(())
    }

    /// Every listed resolver (the DNS tab's rows).
    pub async fn list_dns_resolvers(&self) -> Result<Vec<DnsResolver>> {
        let mut conn = self.conn().await?;
        Ok(DnsResolver::all().exec(&mut conn).await?)
    }

    pub async fn set_dns_resolver_enabled(&self, stamp: &str, enabled: bool) -> Result<()> {
        let db = self;
        let stamp = stamp.to_string();
        retry_on_busy(
            move || {
                let stamp = stamp.clone();
                async move {
                    let mut conn = db.conn().await?;
                    DnsResolver::filter_by_stamp(stamp)
                        .update()
                        .enabled(enabled)
                        .exec(&mut conn)
                        .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    /// The live pool: enabled resolvers that answered the last test, fastest
    /// first, limited to `limit`.
    pub async fn dns_pool(&self, limit: usize) -> Result<Vec<DnsResolver>> {
        let mut conn = self.conn().await?;
        let mut rows: Vec<DnsResolver> = DnsResolver::all().exec(&mut conn).await?;
        rows.retain(|row| {
            row.enabled && row.status == ResolverStatus::Ok && row.latency_ms.is_some()
        });
        rows.sort_by(|a, b| {
            a.latency_ms
                .cmp(&b.latency_ms)
                .then_with(|| a.stamp.cmp(&b.stamp))
        });
        rows.truncate(limit);
        Ok(rows)
    }

    /// Writes one test run: `(stamp, latency_ms, error)`. A `None` latency is
    /// a failed measurement and stores the error class.
    pub async fn apply_dns_test_results(
        &self,
        results: &[(String, Option<u32>, Option<String>)],
    ) -> Result<()> {
        let db = self;
        let results = results.to_vec();
        retry_on_busy(
            move || {
                let results = results.clone();
                async move {
                    let mut conn = db.conn().await?;
                    let at = now_epoch();
                    for (stamp, latency, error) in &results {
                        let status = if latency.is_some() {
                            ResolverStatus::Ok
                        } else {
                            ResolverStatus::Error
                        };
                        DnsResolver::filter_by_stamp(stamp.clone())
                            .update()
                            .latency_ms(latency.map(i64::from))
                            .status(status)
                            .error(error.clone())
                            .checked_at(Some(at))
                            .exec(&mut conn)
                            .await?;
                    }
                    Ok(())
                }
            },
            5,
        )
        .await
    }

    // ── Stats / restore ─────────────────────────────────────────────────

    /// Zero traffic (`today_up/down`, `total_up/down`) and clear
    /// `latency`, `speed_bps`, and `error` on EVERY `profile_stats` row
    /// (query-based update, one statement; the old `clear_all_stats` wiped
    /// server stats + extensions' delay/speed).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn clear_all_stats(&self) -> Result<()> {
        let db = self;
        retry_on_busy(
            move || async move {
                let mut conn = db.conn().await?;
                ProfileStats::all()
                    .update()
                    .traffic(TrafficStats {
                        today_up: 0,
                        today_down: 0,
                        total_up: 0,
                        total_down: 0,
                    })
                    .latency(Latency::default())
                    .error(None)
                    .speed_bps(None)
                    // The stability ring goes with the measurements: "clear all
                    // stats" that left it behind would keep every wiped link
                    // proven (spec `2026-10-09-stab-bin-design` §7.5).
                    .stab_mask(0)
                    .stab_len(0)
                    .exec(&mut conn)
                    .await?;
                // Clearing the measurements and the ring changes every link's
                // evidence state; the version and link count do not change, so
                // `ensure_link_states` would never notice. Rebuild states FIRST
                // so the rank keys read the new proven verdict.
                crate::endpoint_rank::rebuild_all_states(&mut conn).await?;
                crate::endpoint_rank::backfill_all(&mut conn).await?;
                Ok(())
            },
            5,
        )
        .await
    }

    /// Restore a stale endpoint by setting `last_seen_at = now` on all its
    /// links (old `restore_endpoint`).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn restore_endpoint(&self, endpoint_id: EndpointId) -> Result<()> {
        let db = self;
        retry_on_busy(
            move || async move {
                let now = now_epoch();
                let mut conn = db.conn().await?;
                ProfileStats::filter(ProfileStats::fields().endpoint_id().eq(endpoint_id))
                    .update()
                    .last_seen_at(now)
                    .exec(&mut conn)
                    .await?;
                drop(conn);
                db.refresh_endpoint_ranks(&[endpoint_id]).await?;
                Ok(())
            },
            5,
        )
        .await
    }
}

#[cfg(test)]
pub(crate) static FAIL_NAME_CLEAR_AFTER_CHUNKS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(usize::MAX);

#[cfg(test)]
pub(crate) static FAIL_PURGE_AFTER_PAGES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(usize::MAX);

impl Database {
    /// The endpoints whose links carry a failure marker older than `cutoff` —
    /// the error-TTL sweep's id set.
    ///
    /// A projection, not a model load: the caller only needs `endpoint_id` to
    /// refresh the ordering keys, and decoding every link row to keep one
    /// integer cost 25.9 ms against 9.0 ms for this at 74k rows / 14.8k swept
    /// links (`docs/research/2026-11-16-turso-0.9-delta.md` §7).
    /// How many DISTINCT exit IPs the stored successes name (spec
    /// `2026-11-19-probe-truth` S6).
    ///
    /// The corpus is links, not servers: one endpoint's several links share a
    /// host, and one server's several ports share an exit. The page's own
    /// aggregates count endpoints, so this is the only number that says "how
    /// many servers actually work".
    ///
    /// Raw SQL cause (`docs/reference/database-manual-sql.md`): `COUNT(DISTINCT
    /// latency_ip)` is an aggregate over a column no typed projection exposes,
    /// and the page's aggregate is per-endpoint (it joins `endpoint_rank`), so
    /// the question cannot be asked of it.
    pub async fn distinct_exit_ips(&self) -> Result<u64> {
        let mut conn = self.conn().await?;
        let rows = toasty::sql::query(
            "SELECT COUNT(DISTINCT latency_ip) FROM profile_stats \
             WHERE latency_ip IS NOT NULL AND latency_ip <> ''",
        )
        .exec(&mut conn)
        .await?;
        Ok(rows
            .first()
            .and_then(|row| match row {
                toasty_core::stmt::Value::Record(record) => record.fields.first(),
                _ => None,
            })
            .and_then(|value| match value {
                toasty_core::stmt::Value::I64(n) => u64::try_from(*n).ok(),
                _ => None,
            })
            .unwrap_or(0))
    }

    /// One-time clear of the legacy `error_kind = 'name'` population
    /// (2026-12-12 DB optimization T1).
    ///
    /// No current writer creates `name` rows (DNS failures book as
    /// `fast`/`dial`/`io`), so the stored population only shrinks — but
    /// the per-event `clear_name_markers` write stayed hot clearing an
    /// empty set (1,951 slow UPDATE lines in the 2026-12-11 export).
    /// This DATA step (no schema bump) clears the backlog once, stamp
    /// `app_meta.name_markers_cleared`, and refreshes the touched ranks;
    /// the live `clear_name_markers` keeps its semantics behind a
    /// partial-index probe so a future `name` writer would still be
    /// cleared correctly. Same clearing statement as the live path.
    async fn clear_name_markers_once(&self) -> Result<()> {
        const MARKER: &str = "name_markers_cleared";
        const MARKER_VERSION: i64 = 1;
        let mut conn = self.conn().await?;
        if crate::schema::rekey::marker_value(&mut conn, MARKER).await? >= MARKER_VERSION {
            return Ok(());
        }
        let rows = toasty::sql::query(
            "SELECT DISTINCT endpoint_id FROM profile_stats WHERE error_kind = 'name'",
        )
        .exec(&mut conn)
        .await?;
        let mut ids: Vec<EndpointId> = Vec::new();
        for row in &rows {
            if let toasty_core::stmt::Value::Record(record) = row
                && let Some(toasty_core::stmt::Value::I64(id)) = record.fields.first()
            {
                ids.push(EndpointId::new(*id));
            }
        }
        if ids.is_empty() {
            crate::schema::rekey::stamp_marker(&mut conn, MARKER, MARKER_VERSION).await?;
        } else {
            let now = crate::models_toasty::now_epoch();
            for chunk in ids.chunks(500) {
                let list = chunk
                    .iter()
                    .map(|id| id.get().to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                toasty::sql::query(format!(
                    "UPDATE profile_stats SET error = NULL, error_kind = NULL, error_text = NULL, \
                     error_stage = NULL, error_cause = NULL, updated_at = {now} \
                     WHERE error_kind = 'name' AND endpoint_id IN ({list})"
                ))
                .exec(&mut conn)
                .await?;
            }
            drop(conn);
            let _ = self.refresh_endpoint_ranks(&ids).await;
            let mut conn = self.conn().await?;
            crate::schema::rekey::stamp_marker(&mut conn, MARKER, MARKER_VERSION).await?;
        }
        Ok(())
    }

    /// Clear the DNS-derived failure marker on every link of `endpoint_ids`
    /// (spec `2026-11-19-probe-truth-and-ingest-boundary` S4).
    ///
    /// A resolved host is a *retry state*, not a verdict: the marker it carried
    /// ("the name does not resolve") is stale the moment an address exists, so
    /// the link must fall back to "not tested" (bin 12) rather than stay sunk
    /// below every untested row.
    ///
    /// Raw SQL cause (`docs/reference/database-manual-sql.md`): the marker is
    /// an EMBED (`error_kind`/`error_text`/`error_stage`/`error_cause`), and
    /// toasty exposes no filter over an embed's field, so "kind = name" cannot
    /// be written through the typed path. The UPDATE is endpoint-scoped and
    /// touches ONLY the name class: a real marker, a measurement and a purge
    /// verdict are left exactly as they were.
    ///
    /// Returns the number of rows actually cleared. The caller should run
    /// `refresh_endpoint_ranks` only when the count is non-zero — the page
    /// reads the derived keys, not this table, and a zero-row clear must
    /// not take the write gate for rank chunks.
    pub async fn clear_name_markers(&self, endpoint_ids: &[EndpointId]) -> Result<u64> {
        if endpoint_ids.is_empty() {
            return Ok(0);
        }
        // Fast path (2026-12-12 DB optimization T1): no writer has created
        // an `error_kind = 'name'` row since the legacy classifier retired,
        // so the common case is zero matching rows. One partial-index probe
        // (`profile_stats_name_kind`) replaces a chunked write transaction
        // per `NamesResolved` event — those UPDATEs were 1,951 of the slow
        // lines in the 2026-12-11 export. When rows DO match (a legacy row
        // the one-time step has not reached, or a future writer), the
        // original UPDATE path below runs unchanged.
        {
            let mut conn = self.conn().await?;
            let list = endpoint_ids
                .iter()
                .map(|id| id.get().to_string())
                .collect::<Vec<_>>()
                .join(",");
            let probe = toasty::sql::query(format!(
                "SELECT 1 FROM profile_stats WHERE error_kind = 'name' \
                 AND endpoint_id IN ({list}) LIMIT 1"
            ))
            .exec(&mut conn)
            .await?;
            if probe.is_empty() {
                return Ok(0);
            }
        }
        // This is a write the events handler fires per `NamesResolved` event,
        // so it lands in exactly the burst a batch's flushes are also writing
        // (2026-11-20: 62 `database is locked` failures in 10 s). The UPDATE is
        // idempotent, so retrying the whole chunk loop is safe — the same shape
        // `refresh_endpoint_ranks` uses.
        let db = self;
        let ids = endpoint_ids.to_vec();
        // Accumulate across `retry_on_busy` attempts: chunk UPDATEs
        // autocommit, so an attempt that clears early chunks and then hits
        // busy leaves those rows NULL — a retry recounts only its own
        // chunks and could return 0 with rows cleared, skipping the
        // caller's rank refresh and stranding stale S4 bins.
        let cleared_total = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let total = std::sync::Arc::clone(&cleared_total);
        crate::retry_on_busy(
            move || {
                let ids = ids.clone();
                let total = std::sync::Arc::clone(&total);
                async move {
                    let mut conn = db.conn().await?;
                    let now = crate::models_toasty::now_epoch();
                    #[cfg(test)]
                    let mut chunks_done = 0usize;
                    for chunk in ids.chunks(500) {
                        let list = chunk
                            .iter()
                            .map(|id| id.get().to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        toasty::sql::query(format!(
                            "UPDATE profile_stats SET error = NULL, error_kind = NULL, error_text = NULL, \
                             error_stage = NULL, error_cause = NULL, updated_at = {now} \
                             WHERE error_kind = 'name' AND endpoint_id IN ({list})"
                        ))
                        .exec(&mut conn)
                        .await?;
                        // Rows actually cleared, so the caller can skip the
                        // rank refresh when nothing changed (the recurring
                        // write this optimization exists to kill).
                        let rows = toasty::sql::query("SELECT changes()")
                            .exec(&mut conn)
                            .await?;
                        if let Some(toasty_core::stmt::Value::Record(record)) = rows.first()
                            && let Some(toasty_core::stmt::Value::I64(n)) = record.fields.first()
                            && *n > 0
                        {
                            total.fetch_add(
                                u64::try_from(*n).unwrap_or(0),
                                std::sync::atomic::Ordering::Relaxed,
                            );
                        }
                        #[cfg(test)]
                        {
                            chunks_done += 1;
                            if FAIL_NAME_CLEAR_AFTER_CHUNKS
                                .swap(usize::MAX, std::sync::atomic::Ordering::SeqCst)
                                == chunks_done
                            {
                                return Err(crate::DatabaseError::Toasty(
                                    toasty::Error::serialization_failure("database is locked"),
                                ));
                            }
                        }
                    }
                    Ok(())
                }
            },
            5,
        )
        .await?;
        Ok(cleared_total.load(std::sync::atomic::Ordering::Relaxed))
    }

    pub async fn endpoint_ids_with_errors_before(&self, cutoff: i64) -> Result<Vec<EndpointId>> {
        let mut conn = self.conn().await?;
        let rows = toasty::sql::query(format!(
            "SELECT endpoint_id FROM profile_stats \
             WHERE error IS NOT NULL AND updated_at < {cutoff}"
        ))
        .exec(&mut conn)
        .await?;
        Ok(rows
            .iter()
            .filter_map(|row| match row {
                toasty_core::stmt::Value::Record(record) => record.fields.first(),
                _ => None,
            })
            .filter_map(|v| match v {
                toasty_core::stmt::Value::I64(id) => Some(EndpointId::new(*id)),
                _ => None,
            })
            .collect())
    }

    /// Delete `Protocol` rows with no remaining `profile_stats` links — the
    /// shared protocol table's orphan cleanup (the old per-row model had no
    /// shared table to clean). Runs inside the caller's transaction.
    ///
    /// **One statement, raw, and `NOT EXISTS` on purpose.** The typed form
    /// (`links().all(FALSE)`) lowers to `id NOT IN (SELECT protocol_id FROM
    /// profile_stats)`; turso 0.9.0-pre.5 served that as a per-row subquery
    /// loop: measured at 74k protocols it cost **5.37 s**, against **23 ms**
    /// for this anti-join (and 29 ms for the DELETE), in every journal mode —
    /// `docs/research/2026-11-16-turso-0.9-delta.md` §3. The purge runs once
    /// per merged endpoint inside the merge transaction, where that 5 s is
    /// what the 2026-11-16 production dump's 556 s compact pass was made of.
    /// At 0.9.0-pre.6 the IN-list NULL walk was removed and the same statement
    /// answers in **~60 ms** on the same lab
    /// (`docs/research/2026-11-27-turso-0.9.0-pre.6-delta.md` §5.3), so this
    /// rewrite is no longer a 230× cliff — it is still ~2.4× faster and, unlike
    /// `NOT IN`, does not depend on a planner choice.
    /// The same convention as `purge_expired_once`'s candidate scan.
    /// Remove links whose endpoint no longer exists, for the endpoints a
    /// flush touched. Same anti-join as the purge; ids inlined like every
    /// other raw statement here.
    async fn sweep_orphan_links_for(
        tx: &mut dyn toasty::Executor,
        ids: &[EndpointId],
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let list = ids
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join(",");
        toasty::sql::statement(format!(
            "DELETE FROM profile_stats WHERE endpoint_id IN ({list}) AND NOT EXISTS \
             (SELECT 1 FROM endpoints e WHERE e.id = profile_stats.endpoint_id)"
        ))
        .exec(&mut *tx)
        .await?;
        Ok(())
    }

    pub(crate) async fn purge_orphan_protocols(tx: &mut dyn toasty::Executor) -> Result<()> {
        toasty::sql::statement(
            "DELETE FROM protocols WHERE NOT EXISTS \
             (SELECT 1 FROM profile_stats p WHERE p.protocol_id = protocols.id)",
        )
        .exec(&mut *tx)
        .await?;
        Ok(())
    }

    /// The RESTRICTED orphan purge: only the protocols whose links the caller
    /// just deleted can have become orphaned.
    ///
    /// The wholesale form above scans the whole protocol table (23 ms + 29 ms
    /// at 74k rows) once per caller. The compact pass merges one pair per
    /// transaction, so a 171-merge pass paid that scan 171 times (issue 018).
    /// `id IN (…)` is a PK seek per candidate; the anti-join still keeps the
    /// verdict exact. Empty list = no statement.
    pub(crate) async fn purge_orphan_protocols_for(
        tx: &mut dyn toasty::Executor,
        ids: &[ProtocolId],
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut unique: Vec<i64> = ids.iter().map(|id| id.get()).collect();
        unique.sort_unstable();
        unique.dedup();
        let list = unique
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        toasty::sql::statement(format!(
            "DELETE FROM protocols WHERE id IN ({list}) AND NOT EXISTS \
             (SELECT 1 FROM profile_stats p WHERE p.protocol_id = protocols.id)"
        ))
        .exec(&mut *tx)
        .await?;
        Ok(())
    }
}
// ── Route probes (singleton settings row) ───────────────────────────────

impl Database {
    /// The global probe-hostname list; an absent row yields an empty vec.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn get_route_probes(&self) -> Result<Vec<String>> {
        let mut conn = self.conn().await?;
        let rows: Vec<RouteProbes> = RouteProbes::all().exec(&mut conn).await?;
        Ok(rows.into_iter().next().map_or_default(|r| r.hosts))
    }

    /// Replace the global probe-hostname list (singleton `id == "global"`).
    /// Deduped case-insensitively, first spelling kept — same policy as
    /// merge's probe union.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn upsert_route_probes(&self, hosts: Vec<String>) -> Result<()> {
        let db = self;
        let mut seen = std::collections::HashSet::new();
        let deduped: Vec<String> = hosts
            .into_iter()
            .filter(|h| seen.insert(h.to_lowercase()))
            .collect();
        retry_on_busy(
            move || {
                let deduped = deduped.clone();
                async move {
                    let mut conn = db.conn().await?;
                    RouteProbes::upsert_by_id("global".to_string())
                        .hosts(deduped)
                        .exec(&mut conn)
                        .await?;
                    Ok(())
                }
            },
            5,
        )
        .await
    }
}
// ── Bulk upserts (subscription import) ───────────────────────────────
//
// Executor-taking free functions rather than `Database` methods: the caller
// owns the transaction, so a whole batch (endpoints + protocols + links +
// group links) commits as ONE transaction — one fsync per batch instead of
// four, and a crash mid-batch never leaves half a batch stored. Field lists
// are copied verbatim from the single-row methods above — the bulk path must
// never drift from them.

/// Insert-or-update many endpoints on the caller's executor (usually a
/// `&mut Transaction`). Empty slice is a no-op.
///
/// One multi-row statement per chunk instead of one typed upsert per row. The
/// 2026-10-01 import issued **105,147 statements** for this one family;
/// chunked at 400 that is ~263.
///
/// The column set is copied verbatim from the typed single-row builder below —
/// the bulk path must never drift from it. `manual_protocol_override` and
/// `resolved_at` are deliberately NOT written here either: the typed writer
/// leaves them alone, and an import must not clear an operator's override or
/// stamp a resolution the resolver owns.
#[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
pub async fn upsert_endpoints_bulk(tx: &mut impl toasty::Executor, eps: &[Endpoint]) -> Result<()> {
    if eps.is_empty() {
        return Ok(());
    }
    const SPEC: crate::bulk::BulkSpec = crate::bulk::BulkSpec {
        prefix: "/*leas:prepared*/ INSERT INTO \"endpoints\" (\"id\", \"domain\", \"sub_domain\", \"port\", \"ports\", \"last_source\", \"created_at\") VALUES ",
        suffix: " ON CONFLICT(\"id\") DO UPDATE SET \"domain\" = excluded.\"domain\", \"sub_domain\" = excluded.\"sub_domain\", \"port\" = excluded.\"port\", \"ports\" = excluded.\"ports\", \"last_source\" = excluded.\"last_source\"",
        cols: 7,
        width: crate::bulk::ENDPOINT_WIDTH,
    };
    let created = now_epoch();
    let mut sink = crate::bulk::BulkSink::new(&SPEC);
    for e in eps {
        sink.push(
            tx,
            vec![
                typed_i64(e.id.get()),
                typed_text(&e.domain),
                typed_text(&e.sub_domain),
                typed_i64(i64::from(e.port)),
                typed_text(&blob_lit(&e.ports)),
                opt_text_value(e.last_source.as_deref()),
                typed_i64(created),
            ],
        )
        .await?;
    }
    sink.finish(tx).await
}

/// The `ports` column's stored text: an array of `u16` as JSON, matching what
/// the typed upsert writes. A blank list is `[]`, not `NULL`.
fn blob_lit(ports: &[u16]) -> String {
    if ports.is_empty() {
        return "[]".to_owned();
    }
    let mut out = String::with_capacity(ports.len() * 6 + 2);
    out.push('[');
    for (i, p) in ports.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&p.to_string());
    }
    out.push(']');
    out
}

/// Insert-or-update many protocols on the caller's executor.
///
/// Empty slice is a no-op. Same deferred-unloaded guard as
/// `Database::upsert_protocol`.
#[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
pub async fn upsert_protocols_bulk(tx: &mut impl Executor, ps: &[Protocol]) -> Result<()> {
    for p in ps {
        if p.config.is_unloaded() {
            return Err(DatabaseError::Generic(
                "upsert_protocols_bulk: deferred config not loaded (rebuild the Protocol or load it with config included)"
                    .into(),
            ));
        }
    }
    const SPEC: crate::bulk::BulkSpec = crate::bulk::BulkSpec {
        prefix: "/*leas:prepared*/ INSERT INTO protocols (id, sig, proto_kind, transport_type, \
                 security_type, security_sni, security_fp, security_insecure, config, created_at, \
                 testability, reason_code) VALUES ",
        suffix: " ON CONFLICT(id) DO UPDATE SET sig = excluded.sig, \
                 proto_kind = excluded.proto_kind, transport_type = excluded.transport_type, \
                 security_type = excluded.security_type, security_sni = excluded.security_sni, \
                 security_fp = excluded.security_fp, \
                 security_insecure = excluded.security_insecure, config = excluded.config",
        cols: 12,
        width: crate::bulk::PROTOCOL_WIDTH,
    };
    let created = now_epoch();
    let mut sink = crate::bulk::BulkSink::new(&SPEC);
    for p in ps {
        let config = crate::codec::encode(&p.config.get().0).map_err(|e| {
            DatabaseError::Generic(format!("upsert_protocols_bulk: config codec: {e}"))
        })?;
        sink.push(
            tx,
            vec![
                typed_i64(p.id.get()),
                typed_i64(p.sig),
                typed_text(p.proto_kind.as_db_label()),
                typed_text(p.transport.r#type.as_db_label()),
                typed_text(p.security.r#type.as_str()),
                opt_text_value(p.security.sni.as_deref()),
                opt_text_value(p.security.fp.as_deref()),
                TypedValue {
                    value: p
                        .security
                        .insecure
                        .map_or(Value::Null, |b| Value::I64(i64::from(b))),
                    ty: db::Type::Integer(8),
                },
                TypedValue {
                    // The driver owns this copy; `config` (the zeroizing
                    // buffer the codec returned) is wiped on drop.
                    value: Value::Bytes(config.to_vec()),
                    ty: db::Type::Blob,
                },
                typed_i64(created),
                typed_i64(p.testability),
                opt_i64_value(p.reason_code),
            ],
        )
        .await?;
    }
    sink.finish(tx).await
}

/// Bucket verdict updates by their stored `(testability, reason_code)` pair,
/// then emit one statement per bucket (ids chunked at 400 by the caller).
///
/// The reason domain is a coarse family code (11 values), so an import that
/// flips thousands of rows writes a few distinct SETs, not one per row (issue
/// 096). The order is deterministic for tests.
fn verdict_update_groups(
    updates: &[(ProtocolId, u8, Option<u16>)],
) -> Vec<(u8, Option<u16>, Vec<i64>)> {
    let mut groups: std::collections::BTreeMap<(u8, Option<u16>), Vec<i64>> =
        std::collections::BTreeMap::new();
    for (id, testability, reason) in updates {
        groups
            .entry((*testability, *reason))
            .or_default()
            .push(id.get());
    }
    groups
        .into_iter()
        .map(|((testability, reason), ids)| (testability, reason, ids))
        .collect()
}

fn opt_i64_value(value: Option<i64>) -> TypedValue {
    TypedValue {
        value: value.map_or(Value::Null, Value::I64),
        ty: db::Type::Integer(8),
    }
}

const fn typed_i64(value: i64) -> TypedValue {
    TypedValue {
        value: Value::I64(value),
        ty: db::Type::Integer(8),
    }
}

fn typed_text(value: &str) -> TypedValue {
    TypedValue {
        value: Value::String(value.to_owned()),
        ty: db::Type::Text,
    }
}

fn opt_text_value(value: Option<&str>) -> TypedValue {
    TypedValue {
        value: value.map_or(Value::Null, |v| Value::String(v.to_owned())),
        ty: db::Type::Text,
    }
}

/// Insert-or-update many per-pair link rows on the caller's executor — the
/// subscription/import path, and the one writer restricted to the SOURCE
/// columns.
///
/// Empty slice is a no-op. A conflicting row is **left untouched**: the import
/// no longer moves `last_seen_at`/`updated_at` on every re-seen link (that
/// rewrite was the largest avoidable write in a feed refresh). Import presence
/// is recorded on `endpoint_groups.last_seen_at`, and the probe/approval clock
/// is `profile_stats.last_seen_at`, owned by the data-carrying result writer.
/// On create, the VALUES tuple still writes every column; the RESULT and
/// TRAFFIC columns never came from this path anyway.
#[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
pub async fn upsert_links_bulk(
    tx: &mut impl toasty::Executor,
    links: &[ProfileStats],
) -> Result<()> {
    // One multi-row upsert per chunk instead of one typed upsert per row
    // (measured 2026-09-16 over the reference feed: 2,000 links 360 ms → 48 ms).
    exec_link_upsert(tx, links, LINK_SOURCE_CONFLICT_SQL, now_epoch()).await?;
    // Rank refresh is the caller's post-commit job (the write-behind dirty set);
    // keeping it here held the source write lock across a rank reload.
    Ok(())
}

/// The statement half of [`Database::set_endpoint_ip_countries`], on the
/// caller's executor.
///
/// Split out for [`crate::write_behind::CountrySpec`]: the write-behind driver
/// opens its OWN transaction and owns the commit, so a call that opened a
/// second connection (and retried it) inside the driver's tx would deadlock on
/// itself. Every other one-shot caller keeps the public wrapper.
// No `db_method` span here, matching `apply_link_patches_once`: the public
// wrapper already carries one, and the driver calls this from INSIDE its own
// flush — a second, shorter span would be the one `DbMonitor` attributes the
// write to.
pub async fn set_endpoint_ip_countries_once(
    tx: &mut impl Executor,
    rows: &[(EndpointId, std::net::IpAddr, String)],
) -> Result<()> {
    crate::endpoint_ip::set_countries_bulk(tx, rows).await
}

/// Insert-or-update many endpoint↔group links on the caller's executor.
/// Empty slice is a no-op.
///
/// Multi-row per chunk. This was the single largest family on the import path —
/// **204,592 statements** in the 2026-10-01 run, half the total — because a
/// 500-URL batch touches one endpoint once per protocol, and every one of those
/// was its own statement. Chunked at 400 that is ~511.
#[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
pub async fn upsert_endpoint_group_links_bulk(
    tx: &mut impl toasty::Executor,
    egs: &[EndpointGroup],
) -> Result<()> {
    if egs.is_empty() {
        return Ok(());
    }
    const SPEC: crate::bulk::BulkSpec = crate::bulk::BulkSpec {
        prefix: "/*leas:prepared*/ INSERT INTO \"endpoint_groups\" (\"endpoint_id\", \"group_id\", \"last_seen_at\", \"sort_order\") VALUES ",
        suffix: " ON CONFLICT(\"endpoint_id\", \"group_id\") DO UPDATE SET \"last_seen_at\" = excluded.\"last_seen_at\", \"sort_order\" = excluded.\"sort_order\"",
        cols: 4,
        width: crate::bulk::ENDPOINT_WIDTH,
    };
    let mut sink = crate::bulk::BulkSink::new(&SPEC);
    for eg in egs {
        sink.push(
            tx,
            vec![
                typed_i64(eg.endpoint_id.get()),
                typed_text(&eg.group_id),
                typed_i64(eg.last_seen_at),
                TypedValue {
                    value: eg
                        .sort_order
                        .map_or(Value::Null, |o| Value::I64(i64::from(o))),
                    ty: db::Type::Integer(8),
                },
            ],
        )
        .await?;
    }
    sink.finish(tx).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::is_busy_error;
    use crate::models_toasty::HostType;
    use crate::models_toasty::{Latency, PurgeReason, Security, TrafficStats, Transport};
    use leas_proto::proto_spec::common::TransportConfig;
    use toasty::Deferred;

    /// Deterministic fault injection for the resolution batch, scoped to the
    /// two endpoint ids a single test owns — no shared counters, so the tests
    /// can run in parallel.
    pub(super) mod resolution_injection {
        use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

        use crate::DatabaseError;
        use crate::models_toasty::EndpointId;

        /// The endpoint whose chunk must never be written twice.
        static ONCE: AtomicI64 = AtomicI64::new(i64::MIN);
        /// Writes of the `ONCE` endpoint's chunk.
        static WRITES: AtomicUsize = AtomicUsize::new(0);
        /// The endpoint whose chunk reports busy on its next attempt.
        static BUSY: AtomicI64 = AtomicI64::new(i64::MIN);

        /// Arm the two faults: `once` poisons a second write of its chunk,
        /// `busy` fails its chunk's next attempt with a busy error.
        pub(super) fn arm(once: i64, busy: i64) {
            ONCE.store(once, Ordering::SeqCst);
            WRITES.store(0, Ordering::SeqCst);
            BUSY.store(busy, Ordering::SeqCst);
        }

        pub fn inject(chunk: &[(EndpointId, Vec<std::net::IpAddr>, i64)]) -> Option<DatabaseError> {
            let contains = |id: i64| chunk.iter().any(|(endpoint, _, _)| endpoint.get() == id);
            if contains(BUSY.swap(i64::MIN, Ordering::SeqCst)) {
                return Some(DatabaseError::Toasty(toasty::Error::serialization_failure(
                    "database is locked",
                )));
            }
            if contains(ONCE.load(Ordering::SeqCst)) {
                let writes = WRITES.fetch_add(1, Ordering::SeqCst) + 1;
                if writes > 1 {
                    return Some(DatabaseError::Generic(
                        "resolution chunk written twice".into(),
                    ));
                }
            }
            None
        }

        pub(super) fn disarm() {
            ONCE.store(i64::MIN, Ordering::SeqCst);
            BUSY.store(i64::MIN, Ordering::SeqCst);
        }
    }

    /// The generic `app_meta` store: point read, upsert, absent key.
    #[tokio::test]
    async fn app_meta_round_trips_and_upserts() {
        let db = Database::in_memory().await.expect("db");
        assert_eq!(db.meta_get("missing").await.expect("get"), None);
        db.meta_set("psl_version", "2026-01-01T00:00:00Z")
            .await
            .expect("set");
        assert_eq!(
            db.meta_get("psl_version").await.expect("get"),
            Some("2026-01-01T00:00:00Z".to_string())
        );
        db.meta_set("psl_version", "2027-02-02T00:00:00Z")
            .await
            .expect("upsert");
        assert_eq!(
            db.meta_get("psl_version").await.expect("get"),
            Some("2027-02-02T00:00:00Z".to_string())
        );
    }
    use leas_proto::proto_spec::{
        ProtocolConfig, ProtocolKind, SecurityConfig, SecurityType, TransportType, VlessConfig,
    };

    #[test]
    fn hysteria_pin_survives_the_binary_codec_and_keeps_its_verdict() {
        for (pin, bad) in [
            (
                "bf7bebeecc1878789d73090588553cc51b17fb3b64bcefb1a39f26426ac43281",
                false,
            ),
            ("abc123deadbeef", true),
        ] {
            let cfg: leas_proto::proto_spec::ProtocolConfig = serde_json::from_value(
                serde_json::json!({"schema": "Hysteria2", "auth": "pw", "cert_pin_sha256": pin}),
            )
            .expect("config");
            let leas_proto::proto_spec::ProtocolConfig::Hysteria2(hysteria) = &cfg else {
                panic!("hysteria fixture");
            };
            let got = hysteria.cert_sha256_pin();
            assert_eq!(got.is_err(), bad, "accessor pre-codec {pin}: {got:?}");
            assert_eq!(
                leas_proto::proto_spec::is_undialable_shape(&cfg),
                bad,
                "predicate pre-codec {pin}"
            );
            let bytes = crate::codec::encode(&cfg).expect("encode");
            let decoded: leas_proto::proto_spec::ProtocolConfig =
                crate::codec::decode(&bytes).expect("decode");
            assert_eq!(
                leas_proto::proto_spec::is_undialable_shape(&decoded),
                bad,
                "post-codec {pin}"
            );
        }
    }

    #[test]
    fn concurrent_writes_is_opt_in() {
        assert!(!concurrent_writes_from_env(None));
        assert!(concurrent_writes_from_env(Some("1")));
        assert!(concurrent_writes_from_env(Some("true")));
        assert!(!concurrent_writes_from_env(Some("0")));
        assert!(!concurrent_writes_from_env(Some("false")));
        // Legacy alias fallback and precedence: the current name wins.
        assert!(concurrent_writes_from_envs(None, Some("1")));
        assert!(!concurrent_writes_from_envs(None, Some("0")));
        assert!(concurrent_writes_from_envs(Some("1"), Some("0")));
        assert!(!concurrent_writes_from_envs(Some("0"), Some("1")));
    }
    /// The raw multi-row import writers must be indistinguishable from the
    /// typed ones: the row has to come back with the SAME `host_type` label,
    /// the same `ports` text, and the same group membership. A wrong enum
    /// label does not fail the write — it silently mis-classifies the endpoint.
    #[tokio::test]
    async fn multi_row_import_writers_round_trip_through_a_real_database() {
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");

        for (i, ht) in [
            HostType::Ipv4,
            HostType::Ipv6,
            HostType::Dns,
            HostType::Undefined,
        ]
        .into_iter()
        .enumerate()
        {
            let id = 900 + i64::try_from(i).expect("host-kind index fits");
            upsert_endpoints_bulk(
                &mut conn,
                &[Endpoint {
                    id: EndpointId::new(id),
                    domain: Endpoint::derive_domain(&format!("h{i}.example"), ht).0,
                    sub_domain: Endpoint::derive_domain(&format!("h{i}.example"), ht).1,
                    port: 443 + u16::try_from(i).expect("host-kind index fits"),
                    ports: if i == 0 { vec![] } else { vec![80, 443] },
                    last_source: None,
                    manual_protocol_override: None,
                    resolved_at: None,
                    created_at: 0,
                    links: Deferred::default(),
                    group_links: Deferred::default(),
                }],
            )
            .await
            .expect("endpoints bulk");
            upsert_endpoint_group_links_bulk(
                &mut conn,
                &[crate::models_toasty::EndpointGroup {
                    endpoint_id: EndpointId::new(id),
                    group_id: "grp-1".to_owned(),
                    last_seen_at: 42,
                    sort_order: None,
                    endpoint: Deferred::default(),
                    group: Deferred::default(),
                }],
            )
            .await
            .expect("group links bulk");
        }

        // Read the LABELS back as text, which is what a wrong writer would get
        // wrong — not through the typed loader, which would hide it.
        for (i, ht) in [
            HostType::Ipv4,
            HostType::Ipv6,
            HostType::Dns,
            HostType::Undefined,
        ]
        .into_iter()
        .enumerate()
        {
            let id = 900 + i64::try_from(i).expect("host-kind index fits");
            let rows = toasty::sql::query(format!(
                "SELECT domain, ports FROM endpoints WHERE id = {id}"
            ))
            .exec(&mut conn)
            .await
            .expect("read endpoint");
            let record = match &rows[0] {
                toasty_core::stmt::Value::Record(r) => r,
                other => panic!("expected a record, got {other:?}"),
            };
            let label = match &record.fields[0] {
                toasty_core::stmt::Value::String(s) => s.as_str(),
                other => panic!("domain must round-trip as TEXT, got {other:?}"),
            };
            // `domain` is the name for a DNS host, empty for an IP/exotic one
            // (db-rewamp D2/D10) — the stored text IS the identity's domain part.
            let expected = if matches!(ht, HostType::Dns) {
                format!("h{i}.example")
            } else {
                String::new()
            };
            assert_eq!(label, expected, "the stored domain must match the split");
            let groups = toasty::sql::query(format!(
                "SELECT COUNT(*) FROM endpoint_groups WHERE endpoint_id = {id} AND group_id = 'grp-1' AND last_seen_at = 42"
            ))
            .exec(&mut conn)
            .await
            .expect("read group link");
            let count = match &groups[0] {
                toasty_core::stmt::Value::Record(r) => match r.fields.first() {
                    Some(toasty_core::stmt::Value::I64(n)) => *n,
                    other => panic!("expected a count, got {other:?}"),
                },
                other => panic!("expected a record, got {other:?}"),
            };
            assert_eq!(count, 1, "the group link must be stored for endpoint {id}");
        }
    }

    /// The writer gate admits one transaction at a time.
    #[tokio::test]
    async fn write_gate_serializes_writers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let db = Arc::new(Database::in_memory().await.expect("db"));
        let inside = Arc::new(AtomicUsize::new(0));
        let max = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let db = Arc::clone(&db);
            let inside = Arc::clone(&inside);
            let max = Arc::clone(&max);
            handles.push(tokio::spawn(async move {
                let _gate = db.write_guard().await;
                let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                max.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                inside.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for handle in handles {
            handle.await.expect("writer task");
        }
        assert_eq!(max.load(Ordering::SeqCst), 1, "one writer at a time");
    }

    /// Every pooled WAL connection disables the commit-thread autocheckpoint.
    #[tokio::test]
    async fn wal_autocheckpoint_is_disabled_on_every_pool_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path().join("ckpt-pragma.db"))
            .await
            .expect("db");
        // Hold both checkouts at once so the pool cannot hand back the same
        // physical connection twice.
        let mut first = db.connection().await.expect("conn 1");
        let mut second = db.connection().await.expect("conn 2");
        for conn in [&mut first, &mut second] {
            let rows = toasty::sql::query("PRAGMA wal_autocheckpoint")
                .exec(conn)
                .await
                .expect("pragma");
            let value = rows.first().and_then(|row| match row {
                Value::Record(record) => match record.fields.first() {
                    Some(Value::I64(n)) => Some(*n),
                    _ => None,
                },
                _ => None,
            });
            assert_eq!(value, Some(0), "autocheckpoint disabled on a pool conn");
        }
    }

    /// A PASSIVE checkpoint leaves the rows readable.
    #[tokio::test]
    async fn checkpoint_passive_preserves_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path().join("ckpt.db"))
            .await
            .expect("db");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");
        db.upsert_link(&link_struct(1001, 1, 50))
            .await
            .expect("link");
        db.checkpoint_passive().await.expect("checkpoint");
        let mut conn = db.connection().await.expect("conn");
        let count = ProfileStats::all()
            .count()
            .exec(&mut conn)
            .await
            .expect("count");
        assert_eq!(count, 1);
    }

    /// A/B the OLD import transaction shape (rank refresh inside the source
    /// tx) against the NEW one (source tx, then a chunked dirty drain).
    ///
    /// Prints wall time per arm; run with
    /// `cargo nextest run -p leas-db --features perf-lab --run-ignored all wc_ --nocapture`.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wc_import_shape_ab() {
        const N: i64 = 2_000;
        async fn arm(name: &str, in_tx: bool) {
            let dir = tempfile::tempdir().expect("tempdir");
            let db = Database::open(dir.path().join(format!("{name}.db")))
                .await
                .expect("db");
            let mut conn = db.connection().await.expect("conn");
            let endpoints: Vec<Endpoint> = (1..=N)
                .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
                .collect();
            let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 50)).collect();
            let mut tx = conn.transaction().await.expect("seed tx");
            upsert_endpoints_bulk(&mut tx, &endpoints)
                .await
                .expect("eps");
            upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
                .await
                .expect("proto");
            upsert_links_bulk(&mut tx, &links).await.expect("links");
            tx.commit().await.expect("seed commit");
            let ids: Vec<EndpointId> = (1..=N).map(EndpointId::new).collect();
            // The rows exist; a re-import with DO NOTHING writes nothing. Use a
            // RESULT patch-shaped bulk write (upsert) so both arms do the same
            // source work, then isolate the rank timing under test.
            let refreshed: Vec<ProfileStats> = (1..=N)
                .map(|id| {
                    let mut row = link_struct(1001, id, 0);
                    row.updated_at = ts(999);
                    row
                })
                .collect();
            let start = std::time::Instant::now();
            let mut tx = conn.transaction().await.expect("tx");
            upsert_links_bulk(&mut tx, &refreshed)
                .await
                .expect("upsert");
            if in_tx {
                crate::endpoint_rank::refresh(&mut tx, &ids)
                    .await
                    .expect("in-tx rank");
            }
            tx.commit().await.expect("commit");
            let tx_wall = start.elapsed();
            let drain = if in_tx {
                std::time::Duration::ZERO
            } else {
                db.mark_endpoint_ranks_dirty(&ids);
                let t = std::time::Instant::now();
                db.drain_dirty_ranks().await.expect("rank drain");
                t.elapsed()
            };
            println!(
                "wc_import_shape arm={name} in_tx={in_tx} tx={tx_wall:?} drain={drain:?} total={:?}",
                tx_wall + drain
            );
        }
        arm("old", true).await;
        arm("new", false).await;
    }

    /// Re-import write volume: the new `DO NOTHING` conflict action vs the old
    /// `UPDATE last_seen_at/updated_at` shape, measured as WAL bytes.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wc_reimport_volume_ab() {
        const N: i64 = 2_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path().join("reimport.db"))
            .await
            .expect("db");
        let mut conn = db.connection().await.expect("conn");
        let endpoints: Vec<Endpoint> = (1..=N)
            .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
            .collect();
        let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 50)).collect();
        let mut tx = conn.transaction().await.expect("seed tx");
        upsert_endpoints_bulk(&mut tx, &endpoints)
            .await
            .expect("eps");
        upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
            .await
            .expect("proto");
        upsert_links_bulk(&mut tx, &links).await.expect("links");
        tx.commit().await.expect("seed commit");
        db.checkpoint_passive().await.expect("checkpoint");
        let refreshed: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 999)).collect();
        let before = db.wal_bytes();
        let t = std::time::Instant::now();
        let mut tx = conn.transaction().await.expect("do-nothing tx");
        upsert_links_bulk(&mut tx, &refreshed)
            .await
            .expect("upsert");
        tx.commit().await.expect("commit");
        println!(
            "wc_reimport_volume arm=new_do_nothing wal={} time={:?}",
            db.wal_bytes().saturating_sub(before),
            t.elapsed()
        );
        db.checkpoint_passive().await.expect("checkpoint");
        let before = db.wal_bytes();
        let t = std::time::Instant::now();
        toasty::sql::statement("UPDATE profile_stats SET last_seen_at = 999, updated_at = 999")
            .exec(&mut conn)
            .await
            .expect("old update");
        println!(
            "wc_reimport_volume arm=old_update wal={} time={:?}",
            db.wal_bytes().saturating_sub(before),
            t.elapsed()
        );
    }

    /// T5: 8 concurrent writers, gate+retry vs the old ungated/one-shot path.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn wc_writers_ab() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        const WRITERS: i64 = 8;
        const PER: i64 = 512;

        async fn seed(dir: &std::path::Path, name: &str) -> Arc<Database> {
            let db = Arc::new(
                Database::open(dir.join(format!("{name}.db")))
                    .await
                    .expect("db"),
            );
            let mut conn = db.connection().await.expect("conn");
            let endpoints: Vec<Endpoint> = (1..=WRITERS * PER)
                .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
                .collect();
            for chunk in endpoints.chunks(1000) {
                let mut tx = conn.transaction().await.expect("tx");
                upsert_endpoints_bulk(&mut tx, chunk).await.expect("eps");
                tx.commit().await.expect("commit");
            }
            let mut tx = conn.transaction().await.expect("proto tx");
            upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
                .await
                .expect("proto");
            tx.commit().await.expect("commit");
            let links: Vec<ProfileStats> = (1..=WRITERS * PER)
                .map(|id| link_struct(1001, id, 50))
                .collect();
            for chunk in links.chunks(500) {
                let mut tx = conn.transaction().await.expect("link tx");
                upsert_links_bulk(&mut tx, chunk).await.expect("links");
                tx.commit().await.expect("commit");
            }
            db
        }

        fn patches(writer: i64) -> Vec<crate::LinkPatch> {
            (1..=PER)
                .map(|i| {
                    let id = writer * PER + i;
                    crate::LinkPatch {
                        link: link_struct(1001, id, 99),
                        groups: crate::LinkGroups::RESULT,
                    }
                })
                .collect()
        }

        /// The pre-gate writer: a raw deferred transaction, no write gate.
        async fn old_write(db: &Database, p: &[crate::LinkPatch]) -> crate::Result<usize> {
            let mut conn = db.connection().await?;
            let mut tx = conn.transaction().await?;
            let n = Database::apply_link_patches_tx(&mut tx, p, crate::models_toasty::now_epoch())
                .await?;
            tx.commit().await?;
            Ok(n)
        }

        async fn run(db: Arc<Database>, old: bool) -> (usize, u128, u64) {
            let busy = Arc::new(AtomicUsize::new(0));
            let ok = Arc::new(AtomicU64::new(0));
            // A 6 s write holder: longer than the 5 s busy_timeout. The old
            // ungated writers fail; the gated ones queue.
            let holder = {
                let db = Arc::clone(&db);
                tokio::spawn(async move {
                    if old {
                        let mut conn = db.connection().await.expect("holder conn");
                        let mut tx = conn.transaction().await.expect("holder tx");
                        toasty::sql::statement(
                            "UPDATE protocols SET testability = testability WHERE id = 1001",
                        )
                        .exec(&mut tx)
                        .await
                        .expect("holder write");
                        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
                        tx.commit().await.expect("holder commit");
                    } else {
                        let _gate = db.write_guard().await;
                        let mut conn = db.connection().await.expect("holder conn");
                        let mut tx = conn
                            .transaction_builder()
                            .mode(toasty_core::driver::operation::TransactionMode::Immediate)
                            .begin()
                            .await
                            .expect("holder tx");
                        toasty::sql::statement(
                            "UPDATE protocols SET testability = testability WHERE id = 1001",
                        )
                        .exec(&mut tx)
                        .await
                        .expect("holder write");
                        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
                        tx.commit().await.expect("holder commit");
                    }
                })
            };
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let start = std::time::Instant::now();
            let mut tasks = Vec::new();
            for writer in 0..WRITERS {
                let db = Arc::clone(&db);
                let busy = Arc::clone(&busy);
                let ok = Arc::clone(&ok);
                let p = patches(writer);
                tasks.push(tokio::spawn(async move {
                    let result = if old {
                        // The pre-gate shape: raw tx, no gate, no retry.
                        old_write(&db, &p).await
                    } else {
                        db.apply_link_patches(&p).await
                    };
                    match result {
                        Ok(n) => {
                            ok.fetch_add(n as u64, Ordering::SeqCst);
                        }
                        Err(e) => {
                            if crate::is_busy_error(&e) {
                                busy.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }
                }));
            }
            for t in tasks {
                t.await.expect("writer");
            }
            holder.await.expect("holder");
            (
                busy.load(Ordering::SeqCst),
                start.elapsed().as_micros(),
                ok.load(Ordering::SeqCst),
            )
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let old_db = seed(dir.path(), "old").await;
        let new_db = seed(dir.path(), "new").await;
        let (b0, t0, ok0) = run(old_db, true).await;
        let (b1, t1, ok1) = run(new_db, false).await;
        println!("wc_writers old busy={b0} ok={ok0} wall_us={t0}");
        println!("wc_writers new busy={b1} ok={ok1} wall_us={t1}");
    }

    /// T6: reader latency during a 20k-row write and an idle PASSIVE checkpoint.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn wc_checkpoint_arm() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicBool, Ordering};

        const N: i64 = 20_000;

        fn stats(samples: &std::sync::Mutex<Vec<u128>>) -> (usize, u128, u128, u128) {
            let mut v = samples.lock().expect("samples").clone();
            v.sort_unstable();
            if v.is_empty() {
                return (0, 0, 0, 0);
            }
            let at = |num: usize, den: usize| {
                let idx = v.len().saturating_sub(1).saturating_mul(num) / den;
                v[idx]
            };
            (
                v.len(),
                at(1, 2),
                at(99, 100),
                v.last().copied().unwrap_or(0),
            )
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let db = StdArc::new(
            Database::open(dir.path().join("reader.db"))
                .await
                .expect("db"),
        );
        let mut conn = db.connection().await.expect("conn");
        let endpoints: Vec<Endpoint> = (1..=N)
            .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
            .collect();
        for chunk in endpoints.chunks(1000) {
            let mut tx = conn.transaction().await.expect("tx");
            upsert_endpoints_bulk(&mut tx, chunk).await.expect("eps");
            tx.commit().await.expect("commit");
        }
        let mut tx = conn.transaction().await.expect("proto");
        upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
            .await
            .expect("proto");
        tx.commit().await.expect("commit");
        let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 50)).collect();
        for chunk in links.chunks(500) {
            let mut tx = conn.transaction().await.expect("links tx");
            upsert_links_bulk(&mut tx, chunk).await.expect("links");
            tx.commit().await.expect("commit");
        }

        let stop = StdArc::new(AtomicBool::new(false));
        let in_ckpt = StdArc::new(AtomicBool::new(false));
        let write_samples = StdArc::new(std::sync::Mutex::new(Vec::<u128>::new()));
        let ckpt_samples = StdArc::new(std::sync::Mutex::new(Vec::<u128>::new()));
        let reader = {
            let stop = StdArc::clone(&stop);
            let in_ckpt = StdArc::clone(&in_ckpt);
            let ws = StdArc::clone(&write_samples);
            let cs = StdArc::clone(&ckpt_samples);
            let db = StdArc::clone(&db);
            tokio::spawn(async move {
                let mut reader_conn = db.connection().await.expect("reader conn");
                while !stop.load(Ordering::Relaxed) {
                    let t = std::time::Instant::now();
                    let _ = toasty::sql::query("SELECT id FROM protocols WHERE id = 1001")
                        .exec(&mut reader_conn)
                        .await;
                    let us = t.elapsed().as_micros();
                    if us > 0 {
                        if in_ckpt.load(Ordering::Relaxed) {
                            cs.lock().expect("cs").push(us);
                        } else {
                            ws.lock().expect("ws").push(us);
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
        };
        let patches: Vec<crate::LinkPatch> = (1..=N)
            .map(|id| crate::LinkPatch {
                link: link_struct(1001, id, 99),
                groups: crate::LinkGroups::RESULT,
            })
            .collect();
        let start = std::time::Instant::now();
        for chunk in patches.chunks(512) {
            db.apply_link_patches(chunk).await.expect("patches");
        }
        let write_wall = start.elapsed();
        in_ckpt.store(true, Ordering::Relaxed);
        let t = std::time::Instant::now();
        db.checkpoint_passive().await.expect("checkpoint");
        let ckpt_wall = t.elapsed();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        stop.store(true, Ordering::Relaxed);
        reader.await.expect("reader");

        let (wn, w50, w99, wmax) = stats(&write_samples);
        let (cn, c50, c99, cmax) = stats(&ckpt_samples);
        println!(
            "wc_checkpoint write_ms={} write_samples={wn} p50_us={w50} p99_us={w99} max_us={wmax} wal_bytes={}",
            write_wall.as_millis(),
            db.wal_bytes()
        );
        println!(
            "wc_checkpoint passive_ms={} ckpt_samples={cn} p50_us={c50} p99_us={c99} max_us={cmax} wal_bytes_after={}",
            ckpt_wall.as_millis(),
            db.wal_bytes()
        );
    }

    /// T0 attribution: the logged sweep literals idle vs WAL-grown vs a
    /// concurrent gated writer, on a seeded file DB at live cardinality
    /// (24k old rows). Prints a table; asserts nothing.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn wc_sweep_loaded_ab() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicBool, Ordering};

        const N: i64 = 24_000;
        const CUTOFF: i64 = 100;
        async fn time_q(conn: &mut toasty::Connection, sql: &str) -> (usize, u128) {
            let t = std::time::Instant::now();
            let rows = toasty::sql::query(sql.to_owned())
                .exec(conn)
                .await
                .expect("sweep");
            (rows.len(), t.elapsed().as_micros())
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let db = StdArc::new(
            Database::open(dir.path().join("sweep.db"))
                .await
                .expect("db"),
        );
        let mut conn = db.connection().await.expect("conn");
        let endpoints: Vec<Endpoint> = (1..=N)
            .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
            .collect();
        for chunk in endpoints.chunks(1000) {
            let mut tx = conn.transaction().await.expect("tx");
            upsert_endpoints_bulk(&mut tx, chunk).await.expect("eps");
            tx.commit().await.expect("commit");
        }
        let mut tx = conn.transaction().await.expect("proto");
        upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
            .await
            .expect("proto");
        tx.commit().await.expect("commit");
        let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 50)).collect();
        for chunk in links.chunks(500) {
            let mut tx = conn.transaction().await.expect("links tx");
            upsert_links_bulk(&mut tx, chunk).await.expect("links");
            tx.commit().await.expect("commit");
        }
        let ids: Vec<EndpointId> = (1..=N).map(EndpointId::new).collect();
        db.refresh_endpoint_ranks(&ids).await.expect("rank");
        toasty::sql::statement("UPDATE link_state SET domain = 0")
            .exec(&mut conn)
            .await
            .expect("domain");
        db.checkpoint_passive().await.expect("checkpoint");

        let reband = format!(
            "SELECT DISTINCT ps.endpoint_id FROM profile_stats ps \
             WHERE ps.last_seen_at < {CUTOFF} AND EXISTS (SELECT 1 FROM link_state ls \
             WHERE ls.protocol_id = ps.protocol_id AND ls.endpoint_id = ps.endpoint_id \
             AND ls.domain = 0)"
        );
        let orphan = format!(
            "SELECT e.id FROM endpoints e WHERE e.id > {} AND NOT EXISTS \
             (SELECT 1 FROM profile_stats p WHERE p.endpoint_id = e.id \
             AND p.last_seen_at >= {CUTOFF}) ORDER BY e.id LIMIT 10000",
            i64::MIN
        );
        for trial in 0..2 {
            let (n, us) = time_q(&mut conn, &reband).await;
            println!("wc_sweep arm=idle trial={trial} q=reband rows={n} us={us}");
            let (n, us) = time_q(&mut conn, &orphan).await;
            println!("wc_sweep arm=idle trial={trial} q=orphan rows={n} us={us}");
        }
        // WAL-grown arm: churn whole-table updates without checkpointing.
        for _ in 0..30 {
            toasty::sql::statement("UPDATE profile_stats SET updated_at = updated_at + 1")
                .exec(&mut conn)
                .await
                .expect("churn");
        }
        println!("wc_sweep arm=wal_grown wal_bytes={}", db.wal_bytes());
        for trial in 0..2 {
            let (n, us) = time_q(&mut conn, &reband).await;
            println!("wc_sweep arm=wal_grown trial={trial} q=reband rows={n} us={us}");
            let (n, us) = time_q(&mut conn, &orphan).await;
            println!("wc_sweep arm=wal_grown trial={trial} q=orphan rows={n} us={us}");
        }
        db.checkpoint_passive().await.expect("checkpoint2");
        // Concurrent gated writer arm.
        let stop = StdArc::new(AtomicBool::new(false));
        let writer = {
            let stop = StdArc::clone(&stop);
            let db = StdArc::clone(&db);
            tokio::spawn(async move {
                let patches: Vec<crate::LinkPatch> = (1..=4_000)
                    .map(|id| crate::LinkPatch {
                        link: link_struct(1001, id, 60),
                        groups: crate::LinkGroups::RESULT,
                    })
                    .collect();
                let mut round = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let _ = db.apply_link_patches(&patches).await;
                    round += 1;
                    if round.is_multiple_of(8) {
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                    }
                }
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        for trial in 0..3 {
            let (n, us) = time_q(&mut conn, &reband).await;
            println!("wc_sweep arm=concurrent trial={trial} q=reband rows={n} us={us}");
            let (n, us) = time_q(&mut conn, &orphan).await;
            println!("wc_sweep arm=concurrent trial={trial} q=orphan rows={n} us={us}");
        }
        stop.store(true, Ordering::Relaxed);
        let _ = writer.await;
        println!("wc_sweep arm=concurrent wal_bytes={}", db.wal_bytes());
    }

    /// T3 gate: 400-row rank chunks, REPLACE vs guard-form upsert of
    /// *unchanged* tuples. Metrics: wall, WAL delta, `changes()`.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wc_rank_chunk_ab() {
        const N: i64 = 4_000;
        fn lit(v: &toasty_core::stmt::Value) -> String {
            match v {
                toasty_core::stmt::Value::I64(n) => n.to_string(),
                toasty_core::stmt::Value::String(s) => {
                    format!("'{}'", s.replace('\'', "''"))
                }
                toasty_core::stmt::Value::Bytes(b) => {
                    const HEX: &[u8] = b"0123456789abcdef";
                    let mut hex = String::with_capacity(b.len() * 2);
                    for x in b {
                        hex.push(HEX[(x >> 4) as usize] as char);
                        hex.push(HEX[(x & 0xf) as usize] as char);
                    }
                    format!("X'{hex}'")
                }
                _ => "NULL".to_owned(),
            }
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path().join("rank.db"))
            .await
            .expect("db");
        let mut conn = db.connection().await.expect("conn");
        let endpoints: Vec<Endpoint> = (1..=N)
            .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
            .collect();
        for chunk in endpoints.chunks(1000) {
            let mut tx = conn.transaction().await.expect("tx");
            upsert_endpoints_bulk(&mut tx, chunk).await.expect("eps");
            tx.commit().await.expect("commit");
        }
        let mut tx = conn.transaction().await.expect("proto");
        upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
            .await
            .expect("proto");
        tx.commit().await.expect("commit");
        let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 50)).collect();
        for chunk in links.chunks(500) {
            let mut tx = conn.transaction().await.expect("links tx");
            upsert_links_bulk(&mut tx, chunk).await.expect("links");
            tx.commit().await.expect("commit");
        }
        let ids: Vec<EndpointId> = (1..=N).map(EndpointId::new).collect();
        db.refresh_endpoint_ranks(&ids).await.expect("rank seed");
        db.checkpoint_passive().await.expect("checkpoint");

        // Arm REFRESH (production shape today): refresh recomputes
        // identical tuples through the shipped guard-form RANK_SPEC. Its
        // wall is gate-held time (one immediate tx per drain call).
        for trial in 0..3 {
            db.checkpoint_passive().await.expect("ckpt");
            let before = db.wal_bytes();
            let t = std::time::Instant::now();
            db.refresh_endpoint_ranks(&ids).await.expect("refresh");
            println!(
                "wc_rank arm=refresh_guard trial={trial} us={} wal_delta={}",
                t.elapsed().as_micros(),
                db.wal_bytes().saturating_sub(before)
            );
        }
        // Arm GUARD: one multi-row guard-form statement with the stored tuples.
        let rows = toasty::sql::query(
            "SELECT endpoint_id, rank_bin, rank_stab, rank_proven, rank_weight, \
             rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, rank_alive, band \
             FROM endpoint_rank ORDER BY endpoint_id",
        )
        .exec(&mut conn)
        .await
        .expect("read ranks");
        let mut tuples: Vec<String> = Vec::with_capacity(rows.len());
        for row in &rows {
            let toasty_core::stmt::Value::Record(fields) = row else {
                continue;
            };
            let mut tup = String::from("(");
            for (i, f) in fields.iter().enumerate() {
                if i > 0 {
                    tup.push(',');
                }
                tup.push_str(&lit(f));
            }
            tup.push(')');
            tuples.push(tup);
        }
        let guard_sql = |chunk: &[String]| {
            format!(
                "INSERT INTO endpoint_rank (endpoint_id, rank_bin, rank_stab, rank_proven, \
                 rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, \
                 rank_alive, band) VALUES {} \
                 ON CONFLICT(endpoint_id) DO UPDATE SET \
                 rank_bin = excluded.rank_bin, rank_stab = excluded.rank_stab, \
                 rank_proven = excluded.rank_proven, rank_weight = excluded.rank_weight, \
                 rank_domain = excluded.rank_domain, rank_sub_domain = excluded.rank_sub_domain, \
                 rank_addr = excluded.rank_addr, rank_newest_seen = excluded.rank_newest_seen, \
                 rank_alive = excluded.rank_alive, band = excluded.band \
             WHERE endpoint_rank.rank_bin IS NOT excluded.rank_bin \
                OR endpoint_rank.rank_stab IS NOT excluded.rank_stab \
                OR endpoint_rank.rank_proven IS NOT excluded.rank_proven \
                OR endpoint_rank.rank_weight IS NOT excluded.rank_weight \
                OR endpoint_rank.rank_domain IS NOT excluded.rank_domain \
                OR endpoint_rank.rank_sub_domain IS NOT excluded.rank_sub_domain \
                OR endpoint_rank.rank_addr IS NOT excluded.rank_addr \
                OR endpoint_rank.rank_newest_seen IS NOT excluded.rank_newest_seen \
                OR endpoint_rank.rank_alive IS NOT excluded.rank_alive \
                OR endpoint_rank.band IS NOT excluded.band",
                chunk.join(",")
            )
        };
        for trial in 0..3 {
            db.checkpoint_passive().await.expect("ckpt");
            let before = db.wal_bytes();
            let t = std::time::Instant::now();
            let mut tx = conn.transaction().await.expect("guard tx");
            for chunk in tuples.chunks(400) {
                toasty::sql::statement(guard_sql(chunk))
                    .exec(&mut tx)
                    .await
                    .expect("guard");
            }
            tx.commit().await.expect("guard commit");
            println!(
                "wc_rank arm=guard trial={trial} us={} wal_delta={}",
                t.elapsed().as_micros(),
                db.wal_bytes().saturating_sub(before)
            );
        }
        // Arm REPLACE_RAW: the PRE-T3 production shape as a raw statement
        // (RANK_SPEC is guard-form now, so `refresh_endpoint_ranks` above
        // no longer measures REPLACE — this arm keeps the comparison
        // reproducible from HEAD).
        let replace_sql = |chunk: &[String]| {
            format!(
                "INSERT OR REPLACE INTO endpoint_rank (endpoint_id, rank_bin, rank_stab, \
                 rank_proven, rank_weight, rank_domain, rank_sub_domain, rank_addr, \
                 rank_newest_seen, rank_alive, band) VALUES {}",
                chunk.join(",")
            )
        };
        for trial in 0..3 {
            db.checkpoint_passive().await.expect("ckpt");
            let before = db.wal_bytes();
            let t = std::time::Instant::now();
            let mut tx = conn.transaction().await.expect("replace tx");
            for chunk in tuples.chunks(400) {
                toasty::sql::statement(replace_sql(chunk))
                    .exec(&mut tx)
                    .await
                    .expect("replace");
            }
            tx.commit().await.expect("replace commit");
            println!(
                "wc_rank arm=replace_raw trial={trial} us={} wal_delta={}",
                t.elapsed().as_micros(),
                db.wal_bytes().saturating_sub(before)
            );
        }
    }

    /// T5 gate: PASSIVE checkpoint beside a live gated writer — gate-held
    /// (`checkpoint_passive`) vs raw PASSIVE on a separate connection.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn wc_checkpoint_writer_arm() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const N: i64 = 8_000;
        async fn run_arm(db: &std::sync::Arc<Database>, raw: bool) -> (u128, usize, usize, u128) {
            let stop = std::sync::Arc::new(AtomicBool::new(false));
            let errors = std::sync::Arc::new(AtomicUsize::new(0));
            let samples = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u128>::new()));
            let writer = {
                let stop = std::sync::Arc::clone(&stop);
                let errors = std::sync::Arc::clone(&errors);
                let samples = std::sync::Arc::clone(&samples);
                let db = std::sync::Arc::clone(db);
                tokio::spawn(async move {
                    let patches: Vec<crate::LinkPatch> = (1..=2_000)
                        .map(|id| crate::LinkPatch {
                            link: link_struct(1001, id, 70),
                            groups: crate::LinkGroups::RESULT,
                        })
                        .collect();
                    while !stop.load(Ordering::Relaxed) {
                        let t = std::time::Instant::now();
                        match db.apply_link_patches(&patches).await {
                            Ok(_) => samples
                                .lock()
                                .expect("samples")
                                .push(t.elapsed().as_micros()),
                            Err(_) => {
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                })
            };
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let t = std::time::Instant::now();
            if raw {
                let mut c = db.connection().await.expect("raw conn");
                let _ = toasty::sql::query("PRAGMA wal_checkpoint(PASSIVE)")
                    .exec(&mut c)
                    .await;
            } else {
                db.checkpoint_passive().await.expect("gated ckpt");
            }
            let ckpt_us = t.elapsed().as_micros();
            stop.store(true, Ordering::Relaxed);
            let _ = writer.await;
            let mut v = samples.lock().expect("samples").clone();
            v.sort_unstable();
            let max = v.last().copied().unwrap_or(0);
            (ckpt_us, errors.load(Ordering::Relaxed), v.len(), max)
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let db = StdArc::new(
            Database::open(dir.path().join("ckpt.db"))
                .await
                .expect("db"),
        );
        let mut conn = db.connection().await.expect("conn");
        let endpoints: Vec<Endpoint> = (1..=N)
            .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
            .collect();
        for chunk in endpoints.chunks(1000) {
            let mut tx = conn.transaction().await.expect("tx");
            upsert_endpoints_bulk(&mut tx, chunk).await.expect("eps");
            tx.commit().await.expect("commit");
        }
        let mut tx = conn.transaction().await.expect("proto");
        upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
            .await
            .expect("proto");
        tx.commit().await.expect("commit");
        let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 50)).collect();
        for chunk in links.chunks(500) {
            let mut tx = conn.transaction().await.expect("links tx");
            upsert_links_bulk(&mut tx, chunk).await.expect("links");
            tx.commit().await.expect("commit");
        }

        let verify_from = crate::models_toasty::now_epoch();
        let (us, err, n, mx) = run_arm(&db, false).await;
        println!("wc_ckpt_writer arm=gated ckpt_us={us} writer_ops={n} errors={err} max_us={mx}");
        let (us, err, n, mx) = run_arm(&db, true).await;
        println!(
            "wc_ckpt_writer arm=raw_passive ckpt_us={us} writer_ops={n} errors={err} max_us={mx}"
        );
        let mut c = db.connection().await.expect("verify conn");
        // `link_values` binds `updated_at = now` (wall clock), and the RESULT
        // conflict set does not carry `last_seen_at`, so landed patches are
        // observable only as `updated_at` at/after the lab start.
        let rows = toasty::sql::query(format!(
            "SELECT count(*) FROM profile_stats WHERE updated_at >= {verify_from}"
        ))
        .exec(&mut c)
        .await
        .expect("verify");
        println!("wc_ckpt_writer verify_rows={rows:?}");
    }

    /// Old `link_state`-driven reband SQL vs the `profile_stats`-driven EXISTS
    /// shape, on identical seeded rows.
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wc_reband_shape_ab() {
        const N: i64 = 5_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path().join("reband.db"))
            .await
            .expect("db");
        let mut conn = db.connection().await.expect("conn");
        let endpoints: Vec<Endpoint> = (1..=N)
            .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
            .collect();
        let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, 50)).collect();
        let mut tx = conn.transaction().await.expect("seed tx");
        upsert_endpoints_bulk(&mut tx, &endpoints)
            .await
            .expect("eps");
        upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
            .await
            .expect("proto");
        upsert_links_bulk(&mut tx, &links).await.expect("links");
        tx.commit().await.expect("seed commit");
        let ids: Vec<EndpointId> = (1..=N).map(EndpointId::new).collect();
        db.refresh_endpoint_ranks(&ids).await.expect("rank");
        toasty::sql::statement("UPDATE link_state SET domain = 0")
            .exec(&mut conn)
            .await
            .expect("domain");
        let cutoff = 100;
        let old = format!(
            "SELECT DISTINCT ls.endpoint_id FROM link_state ls JOIN profile_stats ps \
             ON ps.protocol_id = ls.protocol_id AND ps.endpoint_id = ls.endpoint_id \
             WHERE ls.domain = 0 AND ps.last_seen_at < {cutoff}"
        );
        let new = format!(
            "SELECT DISTINCT ps.endpoint_id FROM profile_stats ps \
             WHERE ps.last_seen_at < {cutoff} AND EXISTS (SELECT 1 FROM link_state ls \
             WHERE ls.protocol_id = ps.protocol_id AND ls.endpoint_id = ps.endpoint_id \
             AND ls.domain = 0)"
        );
        for (name, sql) in [("old_join", old), ("new_exists", new)] {
            let t = std::time::Instant::now();
            let rows = toasty::sql::query(sql)
                .exec(&mut conn)
                .await
                .expect("query");
            println!(
                "wc_reband_shape arm={name} rows={} time={:?}",
                rows.len(),
                t.elapsed()
            );
        }
    }

    /// DO NOTHING must still insert a link the table does not have.
    #[tokio::test]
    async fn reimport_still_inserts_new_link() {
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");
        let mut tx = conn.transaction().await.expect("tx");
        upsert_links_bulk(&mut tx, &[link_struct(1001, 1, 50)])
            .await
            .expect("bulk insert");
        tx.commit().await.expect("commit");
        let stored = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(stored.last_seen_at, ts(50));
    }

    /// The group stamp is the import-presence clock and must still move.
    #[tokio::test]
    async fn import_group_stamp_still_moves() {
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        let group = |at: i64| crate::models_toasty::EndpointGroup {
            endpoint_id: EndpointId::new(1),
            group_id: "g1".to_owned(),
            last_seen_at: ts(at),
            sort_order: None,
            endpoint: toasty::Deferred::default(),
            group: toasty::Deferred::default(),
        };
        let mut tx = conn.transaction().await.expect("tx");
        upsert_endpoint_group_links_bulk(&mut tx, std::slice::from_ref(&group(50)))
            .await
            .expect("group insert");
        tx.commit().await.expect("commit");
        let mut tx = conn.transaction().await.expect("tx");
        upsert_endpoint_group_links_bulk(&mut tx, std::slice::from_ref(&group(100)))
            .await
            .expect("group update");
        tx.commit().await.expect("commit");
        let stored = crate::models_toasty::EndpointGroup::filter_by_endpoint_id_and_group_id(
            EndpointId::new(1),
            "g1",
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(stored.last_seen_at, ts(100), "group presence still moves");
    }

    /// T8: the shipped `reband_expired` selects only the domain-0 old link and
    /// demotes its endpoint; the domain-1 endpoint is untouched.
    #[tokio::test]
    async fn reband_expired_demotes_only_the_domain_zero_endpoint() {
        async fn band(conn: &mut toasty::Connection, endpoint: i64) -> i64 {
            let rows = toasty::sql::query(format!(
                "SELECT band FROM endpoint_rank WHERE endpoint_id = {endpoint}"
            ))
            .exec(conn)
            .await
            .expect("band query");
            rows.first()
                .and_then(|row| match row {
                    Value::Record(record) => match record.fields.first() {
                        Some(Value::I64(n)) => Some(*n),
                        _ => None,
                    },
                    _ => None,
                })
                .unwrap_or(-1)
        }
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        let now = crate::models_toasty::now_epoch();
        for id in 1..=2 {
            db.upsert_endpoint(&endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
                .await
                .expect("endpoint");
            db.upsert_link(&link_struct(1001, id, now))
                .await
                .expect("link");
        }
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");
        db.refresh_endpoint_ranks(&[EndpointId::new(1), EndpointId::new(2)])
            .await
            .expect("rank");
        toasty::sql::statement("UPDATE profile_stats SET last_seen_at = 50")
            .exec(&mut conn)
            .await
            .expect("age links");
        toasty::sql::statement("UPDATE link_state SET domain = 0")
            .exec(&mut conn)
            .await
            .expect("domain 0");
        toasty::sql::statement("UPDATE link_state SET domain = 1 WHERE endpoint_id = 2")
            .exec(&mut conn)
            .await
            .expect("domain 1");
        let before2 = band(&mut conn, 2).await;
        db.reband_expired().await.expect("reband");
        assert_eq!(
            band(&mut conn, 1).await,
            2,
            "the domain-0 old endpoint demotes"
        );
        assert_eq!(
            band(&mut conn, 2).await,
            before2,
            "the domain-1 endpoint is untouched"
        );
    }

    /// T2 reband boundaries: cross-window links demote exactly like the
    /// unchunked sweep, and a row exactly at the threshold belongs to no
    /// window (strict `<` preserved).
    #[tokio::test]
    async fn reband_below_windows_match_unchunked_boundaries() {
        async fn band(conn: &mut toasty::Connection, endpoint: i64) -> i64 {
            let rows = toasty::sql::query(format!(
                "SELECT band FROM endpoint_rank WHERE endpoint_id = {endpoint}"
            ))
            .exec(conn)
            .await
            .expect("band query");
            rows.first()
                .and_then(|row| match row {
                    Value::Record(record) => match record.fields.first() {
                        Some(Value::I64(n)) => Some(*n),
                        _ => None,
                    },
                    _ => None,
                })
                .unwrap_or(-1)
        }
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        let now = crate::models_toasty::now_epoch();
        seed_endpoint(&mut conn, 1, 1001, "10.0.1.1", HostType::Ipv4, 443, now).await;
        seed_link(&mut conn, 1, 1002, now).await;
        seed_endpoint(&mut conn, 2, 1003, "10.0.1.2", HostType::Ipv4, 443, now).await;
        seed_endpoint(&mut conn, 3, 1004, "10.0.1.3", HostType::Ipv4, 443, now).await;
        db.refresh_endpoint_ranks(&[EndpointId::new(1), EndpointId::new(2), EndpointId::new(3)])
            .await
            .expect("rank");
        // Threshold 1_000_000, window 60: ep1 links at 999_930 (window 1)
        // and 999_990 (window 2); ep2 link exactly at the threshold.
        toasty::sql::query(
            "UPDATE profile_stats SET last_seen_at = 999930 WHERE endpoint_id = 1 AND protocol_id = 1001",
        )
        .exec(&mut conn)
        .await
        .expect("age1");
        toasty::sql::query(
            "UPDATE profile_stats SET last_seen_at = 999990 WHERE endpoint_id = 1 AND protocol_id = 1002",
        )
        .exec(&mut conn)
        .await
        .expect("age2");
        toasty::sql::query("UPDATE profile_stats SET last_seen_at = 1000000 WHERE endpoint_id = 2")
            .exec(&mut conn)
            .await
            .expect("age3");
        // Endpoint 3: its ONLY link sits in the last window
        // ([999990, 1000000)). A sweep that drops/clamps the final window
        // leaves it active — endpoint 1 cannot catch that (window 1 sees
        // it too).
        toasty::sql::query("UPDATE profile_stats SET last_seen_at = 999990 WHERE endpoint_id = 3")
            .exec(&mut conn)
            .await
            .expect("age4");
        toasty::sql::statement("UPDATE link_state SET domain = 0")
            .exec(&mut conn)
            .await
            .expect("domain0");
        let before2 = band(&mut conn, 2).await;
        db.reband_below(1_000_000, 60).await.expect("reband");
        assert_eq!(
            band(&mut conn, 1).await,
            2,
            "cross-window old endpoint demotes like the unchunked sweep"
        );
        assert_eq!(
            band(&mut conn, 2).await,
            before2,
            "row exactly at threshold is in no window and stays put"
        );
        assert_eq!(
            band(&mut conn, 3).await,
            2,
            "only-link-in-last-window endpoint demotes (final window not dropped)"
        );
    }

    /// T2 purge boundaries: a scan window that stops mid-table still finds
    /// every candidate exactly once, linkless endpoints included, and
    /// leaves fresh endpoints alone.
    #[tokio::test]
    async fn purge_expired_pages_finds_candidates_across_scan_windows() {
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        let now = crate::models_toasty::now_epoch();
        for ep in 1..=6 {
            seed_endpoint(
                &mut conn,
                ep,
                1000 + ep,
                "10.0.2.1",
                HostType::Ipv4,
                443,
                now,
            )
            .await;
        }
        // ep3: linkless (vacuous truth). ep5: only old link. ep6: fresh.
        toasty::sql::query("DELETE FROM profile_stats WHERE endpoint_id = 3")
            .exec(&mut conn)
            .await
            .expect("linkless");
        toasty::sql::query("UPDATE profile_stats SET last_seen_at = 50 WHERE endpoint_id = 5")
            .exec(&mut conn)
            .await
            .expect("age5");
        let (deleted, transactions) = db.purge_expired_pages(100, 2).await.expect("purge");
        assert_eq!(deleted, 2, "ep3 (linkless) and ep5 (old) purged");
        // Windows of 2 endpoints: [1,2] no candidates, [3,4] and [5,6] one
        // delete transaction each — exactly 2, not one all-at-once sweep.
        assert_eq!(
            transactions, 2,
            "one delete transaction per candidate window"
        );
        for ep in [3, 5] {
            let rows = toasty::sql::query(format!("SELECT id FROM endpoints WHERE id = {ep}"))
                .exec(&mut conn)
                .await
                .expect("gone");
            assert!(rows.is_empty(), "endpoint {ep} deleted");
        }
        for ep in [1, 2, 4, 6] {
            let rows = toasty::sql::query(format!("SELECT id FROM endpoints WHERE id = {ep}"))
                .exec(&mut conn)
                .await
                .expect("stay");
            assert_eq!(rows.len(), 1, "endpoint {ep} survives");
        }
    }

    /// T2 scope repair across a page boundary: the middle endpoint's
    /// missing scope row is found with page size 1.
    #[tokio::test]
    async fn repair_missing_scopes_paged_heals_boundary_endpoint() {
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        let now = crate::models_toasty::now_epoch();
        for ep in 1..=3 {
            seed_endpoint(
                &mut conn,
                ep,
                2000 + ep,
                "10.0.3.1",
                HostType::Ipv4,
                443,
                now,
            )
            .await;
        }
        db.refresh_endpoint_ranks(&[EndpointId::new(1), EndpointId::new(2), EndpointId::new(3)])
            .await
            .expect("rank");
        toasty::sql::query("DELETE FROM endpoint_rank_scope WHERE endpoint_id = 2")
            .exec(&mut conn)
            .await
            .expect("drop scope");
        crate::endpoint_rank::repair_missing_scopes_paged(&mut conn, 1)
            .await
            .expect("repair");
        let rows = toasty::sql::query(
            "SELECT domain FROM endpoint_rank_scope WHERE endpoint_id = 2 ORDER BY domain",
        )
        .exec(&mut conn)
        .await
        .expect("scope back");
        assert!(!rows.is_empty(), "boundary endpoint scope restored");
    }

    /// T3 guard-form rank write: a changed link statistic still propagates
    /// (the guard must not swallow real updates), and an unchanged refresh
    /// leaves the stored tuple byte-identical.
    #[tokio::test]
    async fn rank_guard_upsert_propagates_changes_and_keeps_unchanged() {
        async fn rank_row(conn: &mut toasty::Connection) -> Vec<String> {
            let rows = toasty::sql::query(
                "SELECT rank_bin, rank_stab, rank_proven, band FROM endpoint_rank \
                 WHERE endpoint_id = 1",
            )
            .exec(conn)
            .await
            .expect("rank");
            let Value::Record(record) = &rows[0] else {
                panic!("rank row");
            };
            record
                .fields
                .iter()
                .map(|f| format!("{f:?}"))
                .collect::<Vec<_>>()
        }
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        let now = crate::models_toasty::now_epoch();
        seed_endpoint(&mut conn, 1, 3001, "10.0.4.1", HostType::Ipv4, 443, now).await;
        db.refresh_endpoint_ranks(&[EndpointId::new(1)])
            .await
            .expect("rank1");
        let before = rank_row(&mut conn).await;
        db.refresh_endpoint_ranks(&[EndpointId::new(1)])
            .await
            .expect("rank2 unchanged");
        assert_eq!(
            rank_row(&mut conn).await,
            before,
            "unchanged refresh keeps the tuple"
        );
        toasty::sql::query(
            "UPDATE profile_stats SET stab_mask = -1, stab_len = 16 WHERE endpoint_id = 1",
        )
        .exec(&mut conn)
        .await
        .expect("stab");
        db.refresh_endpoint_ranks(&[EndpointId::new(1)])
            .await
            .expect("rank3 changed");
        let after = rank_row(&mut conn).await;
        assert_ne!(
            before, after,
            "changed statistic propagates through the guard"
        );
    }

    /// An upsert must be an UPSERT: the second write replaces the mutable
    /// columns and leaves the ones the import does not own.
    #[tokio::test]
    async fn multi_row_endpoint_upsert_replaces_and_preserves() {
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        let mut ep = Endpoint {
            id: EndpointId::new(1),
            domain: Endpoint::derive_domain("old.example", HostType::Ipv4).0,
            sub_domain: Endpoint::derive_domain("old.example", HostType::Ipv4).1,
            port: 1,
            ports: Vec::new(),
            last_source: None,
            manual_protocol_override: None,
            resolved_at: None,
            created_at: 0,
            links: Deferred::default(),
            group_links: Deferred::default(),
        };
        upsert_endpoints_bulk(&mut conn, std::slice::from_ref(&ep))
            .await
            .expect("first");
        // Ownership the import must NOT clear.
        toasty::sql::statement(
            "UPDATE endpoints SET manual_protocol_override = 77, resolved_at = 1234 WHERE id = 1",
        )
        .exec(&mut conn)
        .await
        .expect("set owned columns");
        ep.domain = "new.example".to_owned();
        ep.sub_domain = String::new();
        ep.port = 2;
        upsert_endpoints_bulk(&mut conn, &[ep])
            .await
            .expect("second");

        let rows = toasty::sql::query(
            "SELECT domain, port, manual_protocol_override, resolved_at FROM endpoints WHERE id = 1",
        )
        .exec(&mut conn)
        .await
        .expect("read");
        let r = match &rows[0] {
            toasty_core::stmt::Value::Record(r) => r,
            other => panic!("expected a record, got {other:?}"),
        };
        // `host`/`group_id` are TEXT, `port` is an integer column — read each
        // with its own type rather than assuming.
        let text = |i: usize| -> String {
            match &r.fields[i] {
                toasty_core::stmt::Value::String(s) => s.clone(),
                other => panic!("column {i}: expected text, got {other:?}"),
            }
        };
        let int = |i: usize| -> i64 {
            match &r.fields[i] {
                toasty_core::stmt::Value::I64(n) => *n,
                other => panic!("column {i}: expected an integer, got {other:?}"),
            }
        };
        assert_eq!(text(0), "new.example", "domain must be replaced");
        assert_eq!(int(1), 2, "port must be replaced");
        assert_eq!(int(2), 77, "manual_protocol_override must survive");
        assert_eq!(int(3), 1234, "resolved_at must survive");
    }

    #[tokio::test]
    async fn in_memory_stays_wal_for_schema_lifecycle() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query("PRAGMA journal_mode")
            .exec(&mut conn)
            .await
            .expect("journal mode");
        let mode = rows.first().and_then(|value| match value {
            toasty::stmt::Value::Record(fields) => fields.first().and_then(|field| match field {
                toasty::stmt::Value::String(mode) => Some(mode.as_str()),
                _ => None,
            }),
            _ => None,
        });
        assert_eq!(mode, Some("wal"));
    }
    /// The MVCC checkpoint MUST work on the REAL `Database::open` path.
    ///
    /// This is the ONLY guard on the fix in `file_driver`: it enables
    /// `experimental_mvcc_passive_checkpoint` alongside the MVCC opt-in. Without
    /// it the engine refuses `PRAGMA wal_checkpoint(PASSIVE)` with
    /// `PASSIVE checkpoint requires experimental_mvcc_passive_checkpoint`, and every
    /// auto-checkpoint takes the blocking `Truncate` mode instead of `Passive`.
    ///
    /// It opens a real MVCC handle and runs the statement, so it FAILS if the
    /// flag is dropped from `file_driver` — which
    /// `ping::tests::checkpoint_runs_under_both_journal_modes` cannot do (that
    /// one only asserts a gate predicate whose body is a constant `true`).
    #[tokio::test]
    async fn mvcc_checkpoint_succeeds_on_the_open_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mvcc-ckpt.db");
        let db = Database::open_with_concurrent_writes(&path, true)
            .await
            .expect("open mvcc");
        assert!(db.uses_concurrent_writes());
        let mut conn = db.connection().await.expect("conn");
        for n in 0..200 {
            toasty::sql::statement(format!(
                "INSERT INTO endpoints (id, created_at, domain, sub_domain, port, ports) \
                 VALUES ({n}, 0, 'ck.example', 'ck.example', 443, '[]')"
            ))
            .exec(&mut conn)
            .await
            .expect("insert");
        }
        let rows = toasty::sql::query("PRAGMA wal_checkpoint(PASSIVE)")
            .exec(&mut conn)
            .await
            .expect("MVCC must accept the passive checkpoint (file_driver sets the flag)");
        assert!(!rows.is_empty(), "the checkpoint returns its status row");
    }

    /// The GEO write path under several concurrency topologies — the A/B
    ///
    /// `set_endpoint_ip_countries` is the writer the flow-cost lab's mix arm
    /// reported failing under MVCC and not WAL. Its failures are split by
    /// `is_busy_error`: a spent retry budget is `exhausted`, anything else is
    /// `hard_err` — the distinction that matters, because a `Constraint` is not
    /// retryable at ANY budget and would otherwise read as exhaustion.
    ///
    /// Measured after the `ON CONFLICT` fix: `exhausted=0 hard_err=0` in EVERY
    /// arm, WAL and MVCC, including 16 writers on shared rows — i.e. the residue
    /// the lab showed was the `set_country` TOCTOU, not contention.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing (run with --features perf-lab -- --ignored)"]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "probe arithmetic over a tiny fixed endpoint pool"
    )]
    async fn geo_under_mvcc_probe() {
        #[allow(clippy::too_many_arguments)]
        async fn arm(
            label: &str,
            mvcc: bool,
            writers: usize,
            rows: usize,
            shared: bool,
            vary: bool,
        ) {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("geo.db");
            let db = Arc::new(
                Database::open_with_concurrent_writes(&path, mvcc)
                    .await
                    .expect("open"),
            );
            {
                let mut conn = db.connection().await.expect("conn");
                // A pool big enough for the DISJOINT arm to be genuinely
                // disjoint: 16 writers x 24 txns x 8 rows = 3072 distinct ids.
                for id in 1..=4096 {
                    seed_endpoint(&mut conn, id, id, "geo.example", HostType::Dns, 443, 1).await;
                }
            }
            // Split the outcome three ways: `retry_on_busy` returns Err for BOTH
            // a spent retry budget (a busy error) and a hard error it never
            // retried — conflating them is how a Constraint gets misread as
            // exhaustion.
            let (ok, exhausted, hard_err) = (
                Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            );
            let t0 = std::time::Instant::now();
            let mut set = tokio::task::JoinSet::new();
            for w in 0..writers {
                let db = Arc::clone(&db);
                let ok = Arc::clone(&ok);
                let exhausted = Arc::clone(&exhausted);
                let hard_err = Arc::clone(&hard_err);
                set.spawn(async move {
                    for r in 0..24usize {
                        // `shared` = every writer touches the SAME endpoint ids
                        // (the mix arm's 16x duplication); else disjoint.
                        let batch: Vec<_> = (0..rows)
                            .map(|i| {
                                // DISJOINT means each writer owns a distinct id
                                // BLOCK: never `% 64`, which would make every
                                // batch span all rows.
                                let id = if shared {
                                    (i % 8) as i64 + 1
                                } else {
                                    ((w * 24 + r) * rows + i) as i64 + 1
                                };
                                (
                                    EndpointId::new(id),
                                    std::net::IpAddr::from([
                                        10,
                                        0,
                                        (id / 256) as u8,
                                        (id % 256) as u8,
                                    ]),
                                    if vary {
                                        format!("D{w}")
                                    } else {
                                        "DE".to_string()
                                    },
                                )
                            })
                            .collect();
                        match db.set_endpoint_ip_countries(&batch).await {
                            Ok(()) => {
                                ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(e) => {
                                if crate::is_busy_error(&e) {
                                    exhausted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                } else {
                                    hard_err.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                                if exhausted.load(std::sync::atomic::Ordering::Relaxed)
                                    + hard_err.load(std::sync::atomic::Ordering::Relaxed)
                                    == 1
                                {
                                    println!("GEO ERR: {e}");
                                }
                            }
                        }
                    }
                });
            }
            while set.join_next().await.is_some() {}
            println!(
                "GEOPROBE {label:<10} mvcc={mvcc:<5} writers={writers:<3} rows={rows:<3} shared={shared:<5} vary={vary:<5} wall={:>8.2?} ok={:<4} exhausted={} hard_err={}",
                t0.elapsed(),
                ok.load(std::sync::atomic::Ordering::Relaxed),
                exhausted.load(std::sync::atomic::Ordering::Relaxed),
                hard_err.load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        // Production geometry: the geo drain is ONE owner (the WriteBehind
        // driver), overlapped only by a page seed. So the interesting rows are
        // LOW writer counts, not the lab's 16x.
        for mvcc in [false, true] {
            arm("prod-1w", mvcc, 1, 8, false, false).await;
            arm("prod-2w", mvcc, 2, 8, false, false).await;
            // PRODUCTION TOPOLOGY: TWO owners on the SAME rows. `vary=false` is
            // the seed/drain agreeing (a no-op UPDATE); `vary=true` is a
            // re-resolution racing a stale queued value — last-writer-wins must
            // still hold without a hard error.
            arm("prod-2w-same", mvcc, 2, 8, true, false).await;
            arm("prod-2w-vary", mvcc, 2, 8, true, true).await;
            arm("lab-16w", mvcc, 16, 8, false, false).await;
            arm("overlap", mvcc, 16, 8, true, false).await;
        }
    }

    /// Concurrent single-ping-shaped transactions under `retry_on_busy`, MVCC vs
    /// WAL, counting successes and RETRY EXHAUSTION.
    ///
    /// This answers the question the MVCC-default decision turns on: MVCC
    /// surfaces a same-row conflict at the SECOND write statement (or at COMMIT)
    /// rather than blocking, so the question is not "does it conflict" but
    /// "does the retry budget absorb it". `retry_exhausted` is the number that
    /// matters — a non-zero value means a lost write with MVCC as the default.
    ///
    /// It deliberately mirrors PRODUCTION's retry budget: ONE `retry_on_busy`
    /// (5 attempts) around the tx-scoped write, NOT the public
    /// `apply_link_patches` (which adds its own 5-attempt wrap — nesting them
    /// would measure a 25-attempt budget the app never uses).
    ///
    /// Measured at 32 writers x 60 transactions, several runs: **`retry_exhausted
    /// = 0` on the DISJOINT rows**, WAL and MVCC alike, with MVCC the faster arm
    /// in most runs (84-195 ms vs WAL's 192-775 ms) but not all — the run-to-run
    /// spread exceeds the difference, so treat the wall times as parity. On the
    /// single-row arm MVCC is consistently slower (291-532 ms vs 227-385 ms) and
    /// exhausts at most 1 of 1920, which `WriteBehind::flush` re-stages.
    ///
    /// The production shape is the DISJOINT one: a link's PK is
    /// `(protocol_id, endpoint_id)` and the write-behind coalesces a link's
    /// groups into ONE patch before writing.
    ///
    /// Ignored: timing-based, so it is a probe, not a gate; run it with
    /// `--ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing (run with --features perf-lab -- --ignored)"]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "probe arithmetic over a tiny fixed endpoint count"
    )]
    async fn mvcc_load_probe() {
        const WRITERS: usize = 32;
        const PER: usize = 60;

        async fn arm(label: &str, mvcc: bool, contending: bool) {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("load.db");
            let db = Arc::new(
                Database::open_with_concurrent_writes(&path, mvcc)
                    .await
                    .expect("open"),
            );
            assert_eq!(db.uses_concurrent_writes(), mvcc);
            {
                let mut conn = db.connection().await.expect("conn");
                // `seed_endpoint` also writes the link; give each endpoint its
                // own protocol id so the fixture does not re-insert protocol 1.
                // 32 writers x 60 txn = 1920 distinct ids for the disjoint arm.
                for id in 1..=2048 {
                    seed_endpoint(&mut conn, id, id, "load.example", HostType::Dns, 443, 1).await;
                }
            }
            let ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let exhausted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let t0 = std::time::Instant::now();
            let mut set = tokio::task::JoinSet::new();
            for writer_ix in 0..WRITERS {
                let db = Arc::clone(&db);
                let ok = Arc::clone(&ok);
                let exhausted = Arc::clone(&exhausted);
                set.spawn(async move {
                    for i in 0..PER {
                        let id = if contending {
                            (i % 2) as i64 + 1
                        } else {
                            // GENUINELY disjoint: `% 64` (the first version)
                            // made every writer span all 64 rows, so the
                            // "disjoint" arm was fully overlapping and its
                            // "MVCC faster on disjoint rows" reading was an
                            // artifact of that.
                            (writer_ix * PER + i) as i64 + 1
                        };
                        let mut row = ProfileStats {
                            protocol_id: ProtocolId::new(id),
                            endpoint_id: EndpointId::new(id),
                            last_used_at: None,
                            last_seen_at: 1,
                            latency: Latency::fast((i % 900) as i32),
                            speed_bps: None,
                            error: None,
                            purge_reason: None,
                            stab_mask: 0,
                            stab_len: 0,
                            traffic: TrafficStats {
                                today_up: 0,
                                today_down: 0,
                                total_up: 0,
                                total_down: 0,
                            },
                            created_at: 0,
                            updated_at: 0,
                            version: 1,
                            protocol: toasty::Deferred::default(),
                            endpoint: toasty::Deferred::default(),
                        };
                        row.latency = Latency::fast((i % 900) as i32);
                        let row_patch = LinkPatch {
                            link: row,
                            groups: LinkGroups::RESULT,
                        };
                        // Mirror PRODUCTION exactly: `WriteBehind::flush` wraps
                        // ONE `retry_on_busy` around the tx-scoped write, which
                        // itself does not retry. Calling the public
                        // `apply_link_patches` here would wrap it TWICE (5x5 = 25
                        // attempts), which is not the budget the app uses.
                        let handle = Arc::clone(&db);
                        let row_patch = row_patch.clone();
                        let r = crate::retry_on_busy(
                            || async {
                                let mut conn = handle.connection().await?;
                                let mut tx = conn.transaction().await?;
                                let written = Database::apply_link_patches_tx(
                                    &mut tx,
                                    std::slice::from_ref(&row_patch),
                                    now_epoch(),
                                )
                                .await?;
                                tx.commit().await?;
                                Ok(written)
                            },
                            5,
                        )
                        .await;
                        if r.is_ok() {
                            ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        } else {
                            exhausted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
            while set.join_next().await.is_some() {}
            println!(
                "PROBE {label:<10} mvcc={mvcc:<5} contend={contending:<5} wall={:>8.2?} ok={:<4} retry_exhausted={}",
                t0.elapsed(),
                ok.load(std::sync::atomic::Ordering::Relaxed),
                exhausted.load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        for mvcc in [false, true] {
            arm("disjoint", mvcc, false).await;
            arm("contend", mvcc, true).await;
        }
    }
    /// Micro-batch concurrency probe (T1): compare WAL vs MVCC across batch
    /// sizes (1, 16, 32, 64, 128, 512) with 16 disjoint writers over
    /// a fixed pre-seeded feed, measuring both with and without rank refresh.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[cfg(feature = "perf-lab")]
    #[ignore = "timing probe; prints a table, asserts nothing (run with --features perf-lab -- --ignored)"]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "probe arithmetic over fixed endpoint counts"
    )]
    async fn micro_batch_mvcc_probe() {
        const PRESEEDED_ENDPOINTS: usize = 8192;
        const TOTAL_UPDATES_PER_WRITER: usize = 256;

        async fn run_bench(mvcc: bool, with_rank_refresh: bool, writers: usize, batch_size: usize) {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("micro.db");
            let db = Arc::new(
                Database::open_with_concurrent_writes(&path, mvcc)
                    .await
                    .expect("open"),
            );
            {
                let mut conn = db.connection().await.expect("conn");
                for id in 1..=(PRESEEDED_ENDPOINTS as i64) {
                    seed_endpoint(&mut conn, id, id, "micro.example", HostType::Dns, 443, 1).await;
                }
            }

            let ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let exhausted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let batches_per_writer = TOTAL_UPDATES_PER_WRITER / batch_size;
            let latencies = Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(
                writers * batches_per_writer,
            )));
            let t0 = std::time::Instant::now();
            let mut set = tokio::task::JoinSet::new();

            for writer_ix in 0..writers {
                let db = Arc::clone(&db);
                let ok = Arc::clone(&ok);
                let exhausted = Arc::clone(&exhausted);
                let latencies = Arc::clone(&latencies);
                set.spawn(async move {
                    for b in 0..batches_per_writer {
                        let mut patches = Vec::with_capacity(batch_size);
                        let mut touched_eids = Vec::with_capacity(batch_size);
                        for r in 0..batch_size {
                            // Disjoint slice over preseeded endpoints
                            let raw_ix =
                                (writer_ix * TOTAL_UPDATES_PER_WRITER + b * batch_size + r)
                                    % PRESEEDED_ENDPOINTS;
                            let id = raw_ix as i64 + 1;
                            let eid = EndpointId::new(id);
                            touched_eids.push(eid);
                            let mut row = ProfileStats {
                                protocol_id: ProtocolId::new(id),
                                endpoint_id: eid,
                                last_used_at: None,
                                last_seen_at: 1,
                                latency: Latency::fast(((r + b) % 900) as i32),
                                speed_bps: None,
                                error: None,
                                purge_reason: None,
                                stab_mask: 0,
                                stab_len: 0,
                                traffic: TrafficStats {
                                    today_up: 0,
                                    today_down: 0,
                                    total_up: 0,
                                    total_down: 0,
                                },
                                created_at: 0,
                                updated_at: 0,
                                version: 1,
                                protocol: toasty::Deferred::default(),
                                endpoint: toasty::Deferred::default(),
                            };
                            row.latency = Latency::fast(((r + b) % 900) as i32);
                            patches.push(LinkPatch {
                                link: row,
                                groups: LinkGroups::RESULT,
                            });
                        }

                        let handle = Arc::clone(&db);
                        let tb0 = std::time::Instant::now();
                        let r = crate::retry_on_busy(
                            || {
                                let handle = Arc::clone(&handle);
                                let patches = patches.clone();
                                let touched_eids = touched_eids.clone();
                                async move {
                                    let mut conn = handle.connection().await?;
                                    let mut tx = conn.transaction().await?;
                                    let written = Database::apply_link_patches_tx(
                                        &mut tx,
                                        &patches,
                                        now_epoch(),
                                    )
                                    .await?;
                                    if with_rank_refresh {
                                        crate::endpoint_rank::refresh(&mut tx, &touched_eids)
                                            .await?;
                                    }
                                    tx.commit().await?;
                                    Ok(written)
                                }
                            },
                            5,
                        )
                        .await;

                        let dur_us = tb0.elapsed().as_micros();
                        latencies.lock().await.push(dur_us);

                        if r.is_ok() {
                            ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        } else {
                            exhausted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
            while set.join_next().await.is_some() {}
            let total_dur = t0.elapsed();
            let mut lats = latencies.lock().await.clone();
            lats.sort_unstable();
            let p50 = lats[lats.len() / 2];
            let p95 = lats[(lats.len() * 95) / 100];
            let p99 = lats[(lats.len() * 99) / 100];
            println!(
                "MICROBENCH mode={:<4} rank_ref={:<5} bsize={:<3} wall={:>8.2?} ok={:<4} exhaust={} p50={:>6}µs p95={:>6}µs p99={:>6}µs",
                if mvcc { "MVCC" } else { "WAL" },
                with_rank_refresh,
                batch_size,
                total_dur,
                ok.load(std::sync::atomic::Ordering::Relaxed),
                exhausted.load(std::sync::atomic::Ordering::Relaxed),
                p50,
                p95,
                p99,
            );
        }

        println!("\n=== MICRO BATCH PROBE: 16 writers, WITH rank refresh ===");
        for batch_size in [1, 16, 32, 64, 128, 256] {
            run_bench(false, true, 16, batch_size).await;
            run_bench(true, true, 16, batch_size).await;
        }

        // Production geometry: the geo drain is ONE owner (the WriteBehind
        // driver), overlapped only by a page seed — the interesting rows are
        // LOW writer counts, not the lab's 16x (database.rs probe precedent).
        println!("\n=== MICRO BATCH PROBE: LOW writer counts (1/2/4), batch 32, rank in-tx ===");
        for writers in [1, 2, 4] {
            run_bench(false, true, writers, 32).await;
            run_bench(true, true, writers, 32).await;
        }

        println!(
            "\n=== MICRO BATCH PROBE: 16 writers, WITHOUT rank refresh (Phase 2 decoupling premise) ==="
        );
        for batch_size in [1, 16, 32, 64, 128, 256] {
            run_bench(false, false, 16, batch_size).await;
            run_bench(true, false, 16, batch_size).await;
        }
    }

    #[tokio::test]
    async fn mvcc_conflict_replays_without_losing_update() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open_with_concurrent_writes(dir.path().join("mvcc.db"), true)
            .await
            .expect("file db");
        assert!(db.uses_concurrent_writes());
        let mut setup = db.connection().await.expect("setup connection");
        toasty::sql::query(
            "CREATE TABLE retry_probe (id INTEGER PRIMARY KEY, value TEXT NOT NULL)",
        )
        .exec(&mut setup)
        .await
        .expect("create probe table");
        toasty::sql::query("INSERT INTO retry_probe(id, value) VALUES (1, 'initial')")
            .exec(&mut setup)
            .await
            .expect("seed probe row");

        let mut first = db.connection().await.expect("first connection");
        let mut second = db.connection().await.expect("second connection");
        let mut first_tx = first.transaction().await.expect("first transaction");
        let mut second_tx = second.transaction().await.expect("second transaction");
        toasty::sql::query("UPDATE retry_probe SET value = 'first' WHERE id = 1")
            .exec(&mut first_tx)
            .await
            .expect("first update");
        let second_update =
            toasty::sql::query("UPDATE retry_probe SET value = 'second' WHERE id = 1")
                .exec(&mut second_tx)
                .await;
        let second_error = second_update.expect_err("same-row MVCC update must conflict");
        assert!(is_busy_error(&DatabaseError::Toasty(second_error)));
        first_tx.commit().await.expect("first commit");

        retry_on_busy(
            || async {
                let mut conn = db.connection().await?;
                let mut tx = conn.transaction().await?;
                toasty::sql::query("UPDATE retry_probe SET value = 'retry' WHERE id = 1")
                    .exec(&mut tx)
                    .await?;
                tx.commit().await?;
                Ok(())
            },
            5,
        )
        .await
        .expect("retry update");

        let rows = toasty::sql::query("SELECT value FROM retry_probe WHERE id = 1")
            .exec(&mut setup)
            .await
            .expect("read retried value");
        let value = rows.first().and_then(|value| match value {
            toasty::stmt::Value::Record(fields) => fields.first().and_then(|field| match field {
                toasty::stmt::Value::String(value) => Some(value.as_str()),
                _ => None,
            }),
            _ => None,
        });
        assert_eq!(value, Some("retry"));
    }
    fn ts(secs: i64) -> i64 {
        secs
    }

    fn tcp_transport() -> Transport {
        Transport {
            r#type: TransportType::Tcp,
        }
    }

    fn no_security() -> Security {
        Security {
            r#type: SecurityType::None,
            sni: None,
            fp: None,
            insecure: None,
        }
    }

    fn vless_config() -> ProtocolConfig {
        ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000000000".to_string().into(),
            uuid_origin: None,
            security: SecurityConfig::default(),
            transport: TransportConfig::Tcp,
            encryption: None,
            flow: None,
            path: None,
            splice: None,
            remarks: None,
            mux: None,
        })
    }

    fn zero_traffic() -> TrafficStats {
        TrafficStats {
            today_up: 0,
            today_down: 0,
            total_up: 0,
            total_down: 0,
        }
    }

    /// Insert one endpoint with one protocol and one link at `last_seen`.
    use crate::models_toasty::LinkDomain;

    /// A one-shot page request for the view predicates.
    fn req(view: LinkDomain, active: i64) -> crate::profiles_query::PageRequest {
        crate::profiles_query::PageRequest {
            state: leas_linkstate::StateMask::ALL,
            domain: view,
            active_threshold: active,
            search: None,
            group_id: None,
            sort: crate::profiles_query::PageSort::Test,
            ascending: true,
            offset: 0,
            limit: 10_000,
        }
    }

    /// Endpoint ids in page order.
    async fn ids(db: &Database, req: &crate::profiles_query::PageRequest) -> Vec<i64> {
        db.profiles_page(req)
            .await
            .expect("page")
            .ids
            .iter()
            .map(|id| id.get())
            .collect()
    }

    /// The page's assembled rows.
    async fn rows_of(
        db: &Database,
        req: &crate::profiles_query::PageRequest,
    ) -> Vec<crate::models_toasty::EndpointRow> {
        let meta = db.profiles_page(req).await.expect("page");
        db.load_page_rows(&meta.ids, leas_linkstate::LinkDomain::All)
            .await
            .expect("rows")
    }

    async fn seed_endpoint(
        conn: &mut toasty::Connection,
        endpoint_id: i64,
        protocol_id: i64,
        host: &str,
        host_type: HostType,
        port: u16,
        last_seen: i64,
    ) {
        toasty::create!(Endpoint {
            created_at: 0,
            id: EndpointId::new(endpoint_id),
            domain: Endpoint::derive_domain(host, host_type).0,
            sub_domain: Endpoint::derive_domain(host, host_type).1,
            port,
            ports: Vec::<u16>::new(),
        })
        .exec(conn)
        .await
        .expect("create endpoint");
        seed_link(conn, endpoint_id, protocol_id, last_seen).await;
    }

    /// Insert one additional protocol + link for an existing endpoint.
    async fn seed_link(
        conn: &mut toasty::Connection,
        endpoint_id: i64,
        protocol_id: i64,
        last_seen: i64,
    ) {
        toasty::create!(Protocol {
            testability: 2,
            reason_code: None,
            created_at: 0,
            id: ProtocolId::new(protocol_id),
            sig: protocol_id,
            proto_kind: ProtocolKind::Vless,
            transport: tcp_transport(),
            security: no_security(),
            config: Deferred::from(crate::codec::Bin(vless_config())),
        })
        .exec(conn)
        .await
        .expect("create protocol");

        toasty::create!(ProfileStats {
            created_at: 0,
            updated_at: 0,
            protocol_id: ProtocolId::new(protocol_id),
            endpoint_id: EndpointId::new(endpoint_id),
            last_seen_at: ts(last_seen),
            stab_mask: 0,
            stab_len: 0,
            traffic: zero_traffic(),
            latency: Latency::default(),
        })
        .exec(conn)
        .await
        .expect("create link");
    }

    /// S6: the page counts endpoints; this counts SERVERS. Two links behind
    /// one exit IP are one server, and a blank IP is not a server at all.
    #[tokio::test]
    async fn distinct_exit_ips_counts_servers_not_links() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let now = crate::models_toasty::now_epoch();
        for (ep, pid, ip) in [
            (1, 1001, "203.0.113.7"),
            (2, 1002, "203.0.113.7"),
            (3, 1003, "198.51.100.9"),
            (4, 1004, ""),
        ] {
            seed_endpoint(
                &mut conn,
                ep,
                pid,
                &format!("10.0.1.{ep}"),
                HostType::Ipv4,
                443,
                now,
            )
            .await;
            toasty::sql::query(format!(
                "UPDATE profile_stats SET latency_ip = '{ip}' WHERE endpoint_id = {ep}"
            ))
            .exec(&mut conn)
            .await
            .expect("seed exit ip");
        }
        assert_eq!(
            db.distinct_exit_ips().await.expect("count"),
            2,
            "two distinct addresses, however many links name them"
        );
    }

    /// A capability upgrade invalidates the persisted "not testable" verdict
    /// once: the marker gates the clear, an ordinary failure and a purge
    /// verdict survive, and the same revision does not re-clear a fresh marker.
    #[tokio::test]
    async fn stale_capability_verdicts_clear_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("capability.db");
        let now = crate::models_toasty::now_epoch();
        {
            let db = Database::open(&path).await.expect("fresh open");
            let mut conn = db.connection().await.expect("connection");
            for (ep, pid) in [(1, 1001), (2, 2001), (3, 3001)] {
                toasty::create!(Endpoint {
                    created_at: 0,
                    id: EndpointId::new(ep),
                    domain: Endpoint::derive_domain(&format!("10.0.3.{ep}"), HostType::Ipv4).0,
                    sub_domain: Endpoint::derive_domain(&format!("10.0.3.{ep}"), HostType::Ipv4).1,
                    port: 443,
                    ports: Vec::<u16>::new(),
                })
                .exec(&mut conn)
                .await
                .expect("create endpoint");
                toasty::create!(Protocol {
                    testability: 2,
                    reason_code: None,
                    created_at: 0,
                    id: ProtocolId::new(pid),
                    sig: pid,
                    proto_kind: ProtocolKind::Vless,
                    transport: tcp_transport(),
                    security: no_security(),
                    config: Deferred::from(crate::codec::Bin(
                        serde_json::from_value(serde_json::json!({
                            "schema": "Vless",
                            "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d",
                            "transport": {"type": "tcp"}
                        }))
                        .expect("config"),
                    )),
                })
                .exec(&mut conn)
                .await
                .expect("create protocol");
                toasty::create!(ProfileStats {
                    created_at: 0,
                    updated_at: 0,
                    protocol_id: ProtocolId::new(pid),
                    endpoint_id: EndpointId::new(ep),
                    last_seen_at: ts(now),
                    stab_mask: 0,
                    stab_len: 0,
                    traffic: zero_traffic(),
                    latency: Latency::default(),
                })
                .exec(&mut conn)
                .await
                .expect("create link");
            }
            for (ep, text, purge) in [
                (
                    1,
                    "not testable by the native engine: old gap",
                    None::<&str>,
                ),
                (
                    2,
                    "not testable by the native engine: old gap",
                    Some("config_invalid"),
                ),
                (3, "transport error: ws: 500", None),
            ] {
                let purge_sql = purge.map_or_else(|| "NULL".to_owned(), sql_lit);
                toasty::sql::query(format!(
                    "UPDATE profile_stats SET error = 1, error_kind = 'real', \
                     error_text = {}, purge_reason = {purge_sql} WHERE endpoint_id = {ep}",
                    sql_lit(text)
                ))
                .exec(&mut conn)
                .await
                .expect("seed verdict");
            }
        }

        let db = Database::open(&path).await.expect("reopen");
        db.clear_stale_capability_verdicts(1).await.expect("clear");
        let mut conn = db.connection().await.expect("connection");
        let texts = capability_texts(&mut conn).await;
        assert_eq!(texts[&1], None, "the stale marker must be cleared");
        let rows = toasty::sql::query(
            "SELECT error, error_kind, error_text, error_stage, error_cause \
             FROM profile_stats WHERE endpoint_id = 1",
        )
        .exec(&mut conn)
        .await
        .expect("read cleared columns");
        for row in &rows {
            let toasty_core::stmt::Value::Record(f) = row else {
                continue;
            };
            for (i, value) in f.iter().take(5).enumerate() {
                assert!(
                    matches!(value, toasty_core::stmt::Value::Null),
                    "cleared column {i} must be NULL, got {value:?}"
                );
            }
        }
        assert_eq!(
            texts[&2].as_deref(),
            Some("not testable by the native engine: old gap"),
            "a purge verdict outranks the capability marker"
        );
        assert_eq!(
            texts[&3].as_deref(),
            Some("transport error: ws: 500"),
            "a real failure is not a capability verdict"
        );
        let rows =
            toasty::sql::query("SELECT value FROM app_meta WHERE key = 'capability_version'")
                .exec(&mut conn)
                .await
                .expect("marker");
        let mut marker: Option<String> = None;
        for row in &rows {
            if let toasty_core::stmt::Value::Record(f) = row
                && let Some(toasty_core::stmt::Value::String(v)) = f.first()
            {
                marker = Some(v.clone());
            }
        }
        assert_eq!(marker.as_deref(), Some("1"));

        // The marker gates a second run: a marker written after the upgrade is
        // a current verdict, not a stale one.
        toasty::sql::query(
            "UPDATE profile_stats SET error = 1, error_kind = 'real', \
             error_text = 'not testable by the native engine: later' WHERE endpoint_id = 1",
        )
        .exec(&mut conn)
        .await
        .expect("seed post-upgrade marker");
        drop(conn);
        db.clear_stale_capability_verdicts(1)
            .await
            .expect("second clear");
        let mut conn = db.connection().await.expect("connection");
        assert_eq!(
            capability_texts(&mut conn).await[&1].as_deref(),
            Some("not testable by the native engine: later"),
            "the same revision must not re-clear"
        );
    }

    async fn capability_texts(
        conn: &mut toasty::Connection,
    ) -> std::collections::BTreeMap<i64, Option<String>> {
        let rows = toasty::sql::query(
            "SELECT endpoint_id, error_text FROM profile_stats ORDER BY endpoint_id",
        )
        .exec(conn)
        .await
        .expect("read verdicts");
        let mut out = std::collections::BTreeMap::new();
        for row in &rows {
            let toasty_core::stmt::Value::Record(f) = row else {
                continue;
            };
            let Some(toasty_core::stmt::Value::I64(id)) = f.first() else {
                continue;
            };
            out.insert(
                *id,
                match f.get(1) {
                    Some(toasty_core::stmt::Value::String(s)) => Some(s.clone()),
                    _ => None,
                },
            );
        }
        out
    }

    /// Pagination of the one-time shape purge crosses the page boundary and
    /// leaves the marker stale when a page transaction fails.
    #[tokio::test]
    async fn purge_shapes_pages_across_rows_and_retries_after_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("purge-pages.db");
        let db = Database::open(&path).await.expect("db");
        let invalid: ProtocolConfig = serde_json::from_value(serde_json::json!({
            "schema": "Vless",
            "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d",
            "transport": {"type": "tcp"},
            "flow": "xtls-rprx-direct"
        }))
        .expect("invalid config");
        let valid = vless_config();
        let mut endpoints = Vec::new();
        let mut protocols = Vec::new();
        let mut links = Vec::new();
        for id in 1..=405i64 {
            let pid = 1000 + id;
            let host = format!("purge-{id}.example");
            let (domain, sub_domain) = Endpoint::derive_domain(&host, HostType::Dns);
            endpoints.push(Endpoint {
                id: EndpointId::new(id),
                domain,
                sub_domain,
                port: 443,
                ports: Vec::new(),
                last_source: None,
                manual_protocol_override: None,
                resolved_at: None,
                created_at: 0,
                links: Deferred::default(),
                group_links: Deferred::default(),
            });
            let (config, already_purged) = if id == 1 {
                (valid.clone(), Some(PurgeReason::ConfigInvalid))
            } else if id % 2 == 0 {
                (invalid.clone(), None)
            } else {
                (valid.clone(), None)
            };
            protocols.push(Protocol {
                testability: 2,
                reason_code: None,
                id: ProtocolId::new(pid),
                sig: pid,
                proto_kind: ProtocolKind::Vless,
                transport: tcp_transport(),
                security: no_security(),
                config: Deferred::from(crate::codec::Bin(config)),
                created_at: 0,
                links: Deferred::default(),
            });
            let mut link = link_struct(pid, id, 1);
            link.purge_reason = already_purged;
            links.push(link);
        }
        let mut conn = db.connection().await.expect("conn");
        let mut tx = conn.transaction().await.expect("tx");
        upsert_endpoints_bulk(&mut tx, &endpoints)
            .await
            .expect("endpoints");
        upsert_protocols_bulk(&mut tx, &protocols)
            .await
            .expect("protocols");
        upsert_links_bulk(&mut tx, &links).await.expect("links");
        tx.commit().await.expect("commit");
        toasty::sql::query("DELETE FROM app_meta WHERE key = 'invalid_shapes_purged'")
            .exec(&mut conn)
            .await
            .expect("un-stamp marker");
        drop(conn);

        FAIL_PURGE_AFTER_PAGES.store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(
            db.purge_invalid_shapes_once().await.is_err(),
            "the injected first-page failure surfaces"
        );
        assert_eq!(
            db.meta_get("invalid_shapes_purged").await.expect("marker"),
            None,
            "a failed purge leaves the marker unstamped"
        );

        db.purge_invalid_shapes_once()
            .await
            .expect("retry completes");
        assert_eq!(
            db.meta_get("invalid_shapes_purged").await.expect("marker"),
            Some("6".to_string()),
            "the marker stamps only after the final page"
        );
        let mut conn = db.connection().await.expect("conn");
        let rows = toasty::sql::query(
            "SELECT endpoint_id, purge_reason FROM profile_stats ORDER BY endpoint_id",
        )
        .exec(&mut conn)
        .await
        .expect("verdicts");
        let mut verdicts = std::collections::BTreeMap::new();
        for row in &rows {
            let toasty_core::stmt::Value::Record(fields) = row else {
                continue;
            };
            let Some(toasty_core::stmt::Value::I64(id)) = fields.first() else {
                continue;
            };
            let reason = match fields.get(1) {
                Some(toasty_core::stmt::Value::String(value)) => Some(value.as_str()),
                _ => None,
            };
            verdicts.insert(*id, reason.map(str::to_string));
        }
        for id in 1..=405i64 {
            let expected = if id == 1 || id % 2 == 0 {
                Some("config_invalid".to_string())
            } else {
                None
            };
            assert_eq!(
                verdicts.get(&id),
                Some(&expected),
                "endpoint {id} across the purge page boundary"
            );
        }
    }

    /// S5: the stored shapes no codec can dial get `config_invalid` exactly
    /// once, through the same predicate the ingest gate uses, and a valid row
    /// keeps its NULL verdict.
    #[tokio::test]
    async fn invalid_shapes_are_retired_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("shapes.db");
        let now = crate::models_toasty::now_epoch();
        {
            let db = Database::open(&path).await.expect("fresh open");
            let mut conn = db.connection().await.expect("connection");
            for (ep, pid, config) in [
                // VLESS flow with no TLS/REALITY layer: undialable.
                (
                    1,
                    1001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "tcp"}, "flow": "xtls-rprx-direct"}),
                ),
                // `ss` "method" that is not a cipher: undialable.
                (
                    2,
                    2001,
                    serde_json::json!({"schema": "Ss", "method": "null", "password": "null"}),
                ),
                // Plain VLESS: valid, must stay live.
                (
                    3,
                    3001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "tcp"}}),
                ),
                // A transport host no HTTP request can carry (audit §D3).
                (
                    4,
                    4001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "ws", "host": "RFDJCK.سیسی.wOrLd"}}),
                ),
                // A space PATH is dialable (the request builder encodes it):
                // it must NOT take the config_invalid verdict.
                (
                    5,
                    5001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "ws", "path": "/?ed=2560 PuLaFreeBOT", "host": "example.com"}}),
                ),
                // Hysteria2 with an unknown obfs name: nothing dials it.
                (
                    6,
                    6001,
                    serde_json::json!({"schema": "Hysteria2", "auth": "pw", "obfs": "xplus", "obfs_password": "obfs-secret"}),
                ),
                // Gecko with a valid password (and repaired default sizes):
                // dialable, must stay live.
                (
                    7,
                    7001,
                    serde_json::json!({"schema": "Hysteria2", "auth": "pw", "obfs": "gecko", "obfs_password": "gecko-secret", "obfs_min_packet_size": 2000, "obfs_max_packet_size": 1}),
                ),
                // A VLESS `encryption` value no VLESS implementation dials
                // (spec 2026-11-26 U1): the parser refuses it at import, so a
                // stored row earns the verdict instead of a permanent `[n-a]`.
                (
                    8,
                    8001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "tcp"}, "encryption": "aes-128-gcm"}),
                ),
                // Canonical vision flow with a DOUBLED `-udp443` suffix: feed
                // junk the parser repairs (mihomo serves the shape by
                // truncating it), so the normalisation must reach it before
                // either purge and it must NOT take the retired-flow verdict.
                (
                    9,
                    9001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "tcp"}, "security": {"type": "tls", "sni": "example.com"}, "flow": "xtls-rprx-vision-udp443-udp443"}),
                ),
                // A retired non-vision flow over TLS: a working config on
                // xray<=1.7, refused by all three pins today (D2).
                (
                    10,
                    10001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "tcp"}, "security": {"type": "tls", "sni": "example.com"}, "flow": "xtls-rprx-origin"}),
                ),
                // A malformed canonical REALITY key: marker 5 must re-scan
                // rows stamped 4 and give it the invalid-shape verdict.
                (
                    11,
                    11001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "tcp"}, "security": {"type": "reality", "sni": "example.com", "pbk": "!!not-base64!!", "sid": "ab"}}),
                ),
                // Marker 6: REALITY without its public key is not dialable.
                (
                    12,
                    12001,
                    serde_json::json!({"schema": "Vless", "uuid": "6202b230-417c-4d8e-b624-0f71afa9c75d", "transport": {"type": "tcp"}, "security": {"type": "reality", "sni": "example.com"}}),
                ),
                // A valid Hysteria2 hex pin, seeded below as wrongly purged by
                // the old base64-SPKI predicate. The repair must clear it.
                (
                    13,
                    13001,
                    serde_json::json!({"schema": "Hysteria2", "auth": "pw", "cert_pin_sha256": "bf7bebeecc1878789d73090588553cc51b17fb3b64bcefb1a39f26426ac43281"}),
                ),
                // A malformed pin: the repair must NOT clear this verdict.
                (
                    14,
                    14001,
                    serde_json::json!({"schema": "Hysteria2", "auth": "pw", "cert_pin_sha256": "abc123deadbeef"}),
                ),
            ] {
                // The endpoint only: this fixture owns the protocol row (it
                // carries the shape under test), so `seed_endpoint` would
                // create a second protocol with the same id.
                toasty::create!(Endpoint {
                    created_at: 0,
                    id: EndpointId::new(ep),
                    domain: Endpoint::derive_domain(&format!("10.0.2.{ep}"), HostType::Ipv4).0,
                    sub_domain: Endpoint::derive_domain(&format!("10.0.2.{ep}"), HostType::Ipv4).1,
                    port: 443,
                    ports: Vec::<u16>::new(),
                })
                .exec(&mut conn)
                .await
                .expect("create endpoint");
                toasty::create!(Protocol {
                    testability: 2,
                    reason_code: None,
                    created_at: 0,
                    id: ProtocolId::new(pid),
                    sig: pid,
                    proto_kind: match config["schema"].as_str() {
                        Some("Ss") => ProtocolKind::Shadowsocks,
                        Some("Hysteria2") => ProtocolKind::Hysteria2,
                        _ => ProtocolKind::Vless,
                    },
                    transport: tcp_transport(),
                    security: no_security(),
                    config: Deferred::from(crate::codec::Bin(
                        serde_json::from_value(config).expect("config")
                    )),
                })
                .exec(&mut conn)
                .await
                .expect("create protocol");
                toasty::create!(ProfileStats {
                    created_at: 0,
                    updated_at: 0,
                    protocol_id: ProtocolId::new(pid),
                    endpoint_id: EndpointId::new(ep),
                    last_seen_at: ts(now),
                    stab_mask: 0,
                    stab_len: 0,
                    traffic: zero_traffic(),
                    latency: Latency::default(),
                })
                .exec(&mut conn)
                .await
                .expect("create link");
            }
        }

        // Model "rows imported before this build": the first open stamped the
        // step (no rows existed yet), so clear the markers and reopen. The flow
        // normalisation runs from `schema::migrate`, so its marker must go too,
        // or the reopened database would skip the repair.
        {
            let db = Database::open(&path).await.expect("seed-state open");
            let mut conn = db.connection().await.expect("connection");
            // An existing DB from before the marker-6 predicate: stamped 5,
            // the immediately previous version, so a revert of the 6 bump is
            // caught by this fixture.
            toasty::sql::query(
                "INSERT INTO app_meta (key, value) VALUES ('invalid_shapes_purged', '5') \
                 ON CONFLICT(key) DO UPDATE SET value = '5'",
            )
            .exec(&mut conn)
            .await
            .expect("seed stale marker");
            toasty::sql::query(
                "DELETE FROM app_meta WHERE key IN \
                 ('vless_flow_normalized', 'deprecated_flows_purged', 'hysteria2_pin_repair')",
            )
            .exec(&mut conn)
            .await
            .expect("un-stamp the flow steps");
            toasty::sql::query(
                "UPDATE profile_stats SET purge_reason = 'config_invalid' \
                 WHERE endpoint_id = 13",
            )
            .exec(&mut conn)
            .await
            .expect("seed the old pin purge");
        }

        // Reopen: the one-time step runs and stamps.
        let db = Database::open(&path).await.expect("migrating reopen");
        let mut conn = db.connection().await.expect("connection");
        for (ep, want) in [
            (1, Some("config_invalid")),
            (2, Some("config_invalid")),
            (3, None),
            (4, Some("config_invalid")),
            (5, None),
            (6, Some("config_invalid")),
            (7, None),
            // U1: the encryption value no implementation dials.
            (8, Some("config_invalid")),
            // U6: repaired by the normalisation, so not retired.
            (9, None),
            // D2: a retired variant.
            (10, Some("config_invalid")),
            // Marker 5: a malformed canonical REALITY key.
            (11, Some("config_invalid")),
            // Marker 6: REALITY missing its public key.
            (12, Some("config_invalid")),
            // The valid pin was cleared by the pin repair.
            (13, None),
            // The malformed pin keeps its invalid-shape verdict.
            (14, Some("config_invalid")),
        ] {
            let rows = toasty::sql::query(
                "SELECT endpoint_id, purge_reason FROM profile_stats ORDER BY endpoint_id",
            )
            .exec(&mut conn)
            .await
            .expect("read verdicts");
            let mut got: Option<String> = None;
            for row in &rows {
                let toasty_core::stmt::Value::Record(f) = row else {
                    continue;
                };
                if let (Some(toasty_core::stmt::Value::I64(id)), kind) = (f.first(), f.get(1))
                    && *id == ep
                {
                    got = match kind {
                        Some(toasty_core::stmt::Value::String(s)) => Some(s.clone()),
                        _ => None,
                    };
                }
            }
            assert_eq!(
                got.as_deref(),
                want,
                "endpoint {ep}: the invalid-shape verdict"
            );
        }

        // U6 + ordering: the doubled suffix was repaired, and the repaired row
        // is the one the deprecated-flow purge did NOT claim.
        let rows = toasty::sql::query(
            "SELECT p.config FROM profile_stats ps JOIN protocols p ON p.id = ps.protocol_id \
             WHERE ps.endpoint_id = 9",
        )
        .exec(&mut conn)
        .await
        .expect("read repaired config");
        let config = rows.first().and_then(|row| {
            let toasty_core::stmt::Value::Record(f) = row else {
                return None;
            };
            f.first().and_then(|v| {
                crate::codec::decode_value::<leas_proto::proto_spec::ProtocolConfig>(v).ok()
            })
        });
        let config = config.expect("the repaired row still exists");
        let leas_proto::proto_spec::ProtocolConfig::Vless(vless) = config else {
            panic!("expected a VLESS config");
        };
        assert_eq!(
            vless.flow.as_deref(),
            Some("xtls-rprx-vision-udp443"),
            "the doubled suffix must be collapsed once"
        );

        drop(conn);

        // Second open: the markers make it a no-op (re-stamp, no rewrite).
        let db = Database::open(&path).await.expect("second reopen");
        let mut conn = db.connection().await.expect("connection");
        for (key, want) in [
            ("invalid_shapes_purged", "6"),
            ("deprecated_flows_purged", "1"),
            ("vless_flow_normalized", "1"),
            ("hysteria2_pin_repair", "1"),
        ] {
            let rows =
                toasty::sql::query(format!("SELECT value FROM app_meta WHERE key = '{key}'"))
                    .exec(&mut conn)
                    .await
                    .expect("marker");
            let stamped = rows.first().and_then(|row| {
                let toasty_core::stmt::Value::Record(f) = row else {
                    return None;
                };
                match f.first() {
                    Some(toasty_core::stmt::Value::String(s)) => Some(s.clone()),
                    _ => None,
                }
            });
            assert_eq!(
                stamped.as_deref(),
                Some(want),
                "{key} stamps the version that makes a second open a no-op"
            );
        }
    }

    /// T1: a legacy `name` backlog present at open (no marker stamped) is
    /// cleared by the one-time step; afterwards the live
    /// `clear_name_markers` still clears a newly-dirtied row (probe path),
    /// so S4 semantics survive the optimization.
    #[tokio::test]
    async fn name_marker_backlog_cleared_once_at_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nameclear.db");
        let now = crate::models_toasty::now_epoch();
        {
            let db = Database::open(path.clone()).await.expect("db1");
            let mut conn = db.connection().await.expect("conn");
            seed_endpoint(&mut conn, 1, 1001, "10.9.0.1", HostType::Ipv4, 443, now).await;
            toasty::sql::query(
                "UPDATE profile_stats SET error = 1, error_kind = 'name', \
                 error_text = 'dns' WHERE endpoint_id = 1",
            )
            .exec(&mut conn)
            .await
            .expect("seed name");
            // Simulate a file written by the old binary: rows exist, the
            // new marker does not.
            toasty::sql::query("DELETE FROM app_meta WHERE key = 'name_markers_cleared'")
                .exec(&mut conn)
                .await
                .expect("unstamp");
        }
        let db = Database::open(path).await.expect("db2");
        let mut conn = db.connection().await.expect("conn");
        let kind = |v: &toasty_core::stmt::Value| match v {
            toasty_core::stmt::Value::Record(r) => r.fields.first().cloned(),
            _ => None,
        };
        let rows = toasty::sql::query("SELECT error_kind FROM profile_stats WHERE endpoint_id = 1")
            .exec(&mut conn)
            .await
            .expect("read");
        assert!(
            matches!(kind(&rows[0]), Some(toasty_core::stmt::Value::Null) | None),
            "backlog name row cleared at open: {:?}",
            rows.first()
        );
        let rows =
            toasty::sql::query("SELECT value FROM app_meta WHERE key = 'name_markers_cleared'")
                .exec(&mut conn)
                .await
                .expect("marker");
        assert_eq!(rows.len(), 1, "marker stamped");
        // Live path still clears a row dirtied after the step.
        toasty::sql::query(
            "UPDATE profile_stats SET error = 1, error_kind = 'name', \
             error_text = 'dns' WHERE endpoint_id = 1",
        )
        .exec(&mut conn)
        .await
        .expect("re-dirty");
        let cleared = db
            .clear_name_markers(&[EndpointId::new(1)])
            .await
            .expect("live clear");
        assert_eq!(cleared, 1, "live path cleared the re-dirtied row");
        let rows = toasty::sql::query("SELECT error_kind FROM profile_stats WHERE endpoint_id = 1")
            .exec(&mut conn)
            .await
            .expect("read2");
        assert!(
            matches!(kind(&rows[0]), Some(toasty_core::stmt::Value::Null) | None),
            "live clear still empties the marker: {:?}",
            rows.first()
        );
    }

    /// The cleared count must survive a busy retry: chunk UPDATEs
    /// autocommit, so a first attempt that clears chunk 1 and then hits
    /// an injected busy error must still report ALL rows cleared —
    /// returning only the retry's chunks would under-report (and a retry
    /// that found nothing left would return 0, skipping the caller's
    /// rank refresh with cleared rows stranded at stale bins). The busy
    /// error is injected deterministically (`FAIL_NAME_CLEAR_AFTER_CHUNKS`,
    /// the `resolution_injection` pattern), not raced with a real lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn clear_name_markers_count_survives_busy_retry() {
        use std::sync::Arc as StdArc;

        // 5,001 rows = 11 chunks of 500: the tail is long enough that the
        const N: i64 = 5_001;
        async fn name_count(conn: &mut toasty::Connection) -> i64 {
            let rows =
                toasty::sql::query("SELECT count(*) FROM profile_stats WHERE error_kind = 'name'")
                    .exec(conn)
                    .await
                    .expect("count");
            match &rows[0] {
                toasty_core::stmt::Value::Record(r) => match r.fields.first() {
                    Some(toasty_core::stmt::Value::I64(n)) => *n,
                    _ => -1,
                },
                _ => -1,
            }
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let db = StdArc::new(
            Database::open(dir.path().join("busy-clear.db"))
                .await
                .expect("db"),
        );
        let mut conn = db.connection().await.expect("conn");
        let now = crate::models_toasty::now_epoch();
        // Bulk-seeded like the labs (comment above sketches why 11 chunks).
        // lock reliably lands mid-loop (a 3-chunk tail could finish before
        // the poll noticed chunk 1 and the test would pass without ever
        // retrying — non-discriminating).
        let endpoints: Vec<Endpoint> = (1..=N)
            .map(|id| endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
            .collect();
        for chunk in endpoints.chunks(1000) {
            let mut tx = conn.transaction().await.expect("tx");
            upsert_endpoints_bulk(&mut tx, chunk).await.expect("eps");
            tx.commit().await.expect("commit");
        }
        let mut tx = conn.transaction().await.expect("proto");
        upsert_protocols_bulk(&mut tx, std::slice::from_ref(&protocol_struct(1001)))
            .await
            .expect("proto");
        tx.commit().await.expect("commit");
        let links: Vec<ProfileStats> = (1..=N).map(|id| link_struct(1001, id, now)).collect();
        for chunk in links.chunks(500) {
            let mut tx = conn.transaction().await.expect("links tx");
            upsert_links_bulk(&mut tx, chunk).await.expect("links");
            tx.commit().await.expect("commit");
        }
        toasty::sql::query(
            "UPDATE profile_stats SET error = 1, error_kind = 'name', error_text = 'dns'",
        )
        .exec(&mut conn)
        .await
        .expect("seed name rows");
        assert_eq!(name_count(&mut conn).await, N);
        let ids: Vec<EndpointId> = (1..=N).map(EndpointId::new).collect();
        // Arm the seam: chunk 1 autocommits (500 rows into the
        // accumulator), then a serialization failure forces
        // `retry_on_busy` to re-run the whole closure. Without the
        // cross-attempt accumulator the returned count would miss
        // chunk 1 and read 4,501, not 5,001.
        FAIL_NAME_CLEAR_AFTER_CHUNKS.store(1, std::sync::atomic::Ordering::SeqCst);
        let cleared = db.clear_name_markers(&ids).await.expect("clear");
        assert_eq!(cleared, N as u64, "count spans both attempts");
        assert_eq!(name_count(&mut conn).await, 0);
    }

    /// S4: a resolved host drops its name-class marker, and ONLY that. A real
    /// marker and a purge verdict are statements about the config, not about
    /// DNS, so they stay exactly as they were.
    #[tokio::test]
    async fn clearing_name_markers_leaves_real_markers_and_purges_alone() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let now = crate::models_toasty::now_epoch();
        for (ep, pid) in [(1, 1001), (2, 1002), (3, 1003)] {
            seed_endpoint(
                &mut conn,
                ep,
                pid,
                &format!("10.0.0.{ep}"),
                HostType::Ipv4,
                443,
                now,
            )
            .await;
        }
        // One name marker, one real marker, one name marker on a purged row.
        for (ep, kind, purge) in [
            (1, "name", None),
            (2, "real", None),
            (3, "name", Some("config_invalid")),
        ] {
            toasty::sql::query(format!(
                "UPDATE profile_stats SET error = 1, error_kind = '{kind}', \
                 error_text = 'marker', purge_reason = {} WHERE endpoint_id = {ep}",
                purge.map_or_else(|| "NULL".to_string(), |r| format!("'{r}'"))
            ))
            .exec(&mut conn)
            .await
            .expect("seed marker");
        }

        let ids = [EndpointId::new(1), EndpointId::new(2), EndpointId::new(3)];
        let cleared = db.clear_name_markers(&ids).await.expect("clear");
        assert_eq!(cleared, 2, "exactly the two name rows cleared");
        // Steady state: a second clear touches nothing and reports zero,
        // which is what lets the caller skip the rank refresh entirely.
        let cleared = db.clear_name_markers(&ids).await.expect("clear again");
        assert_eq!(cleared, 0, "no name rows left to clear");

        // A purged row's name marker is cleared too: the marker is a DNS
        // statement, the verdict is the retirement. What must survive on row 3
        // is `purge_reason`, asserted below.
        for (ep, want_kind) in [(1, None), (2, Some("real")), (3, None)] {
            let rows = toasty::sql::query(format!(
                "SELECT error_kind FROM profile_stats WHERE endpoint_id = {ep}"
            ))
            .exec(&mut conn)
            .await
            .expect("read back");
            let got = rows.first().and_then(|v| match v {
                toasty_core::stmt::Value::Record(record) => record.fields.first(),
                _ => None,
            });
            match want_kind {
                None => assert!(
                    matches!(got, Some(toasty_core::stmt::Value::Null) | None),
                    "endpoint {ep}: a resolved name must clear the marker"
                ),
                Some(kind) => assert_eq!(
                    got,
                    Some(&toasty_core::stmt::Value::String(kind.to_string())),
                    "endpoint {ep}: the {kind} marker must stay"
                ),
            }
        }
        // The purged row keeps its verdict.
        let rows =
            toasty::sql::query("SELECT purge_reason FROM profile_stats WHERE endpoint_id = 3")
                .exec(&mut conn)
                .await
                .expect("read purge");
        assert!(
            matches!(
                rows.first().and_then(|v| match v {
                    toasty_core::stmt::Value::Record(record) => record.fields.first(),
                    _ => None,
                }),
                Some(toasty_core::stmt::Value::String(reason)) if reason == "config_invalid"
            ),
            "a verdict is not DNS-derived and must survive the clear"
        );
    }

    #[tokio::test]
    async fn active_and_stale_windows() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        // Band membership is materialized against `now − ttl` (default 7d) at
        // refresh time, so the fixture uses real-clock-relative timestamps: one
        // fresh endpoint and one older than the ttl.
        let now = crate::models_toasty::now_epoch();
        seed_endpoint(&mut conn, 1, 1001, "5.6.7.8", HostType::Ipv4, 443, now).await;
        seed_endpoint(
            &mut conn,
            2,
            2001,
            "9.10.11.12",
            HostType::Ipv4,
            80,
            now - 8 * 86_400,
        )
        .await;

        // The fixture seeded with raw writes: make the stored keys follow.
        db.repair_endpoint_ranks().await.expect("ranks");

        // Active: only the fresh endpoint (the `active` arg is now advisory —
        // membership is the stored `band`).
        let active = req(LinkDomain::Active, now - 7 * 86_400);
        assert_eq!(ids(&db, &active).await, vec![1]);

        // Stale: only the older-than-ttl endpoint.
        let stale = req(LinkDomain::Purgatory, now - 7 * 86_400);
        assert_eq!(ids(&db, &stale).await, vec![2]);

        // Count matches the stale view.
        assert_eq!(db.profiles_page(&stale).await.expect("count").total, 1);
    }

    #[tokio::test]
    async fn rows_are_assembled_with_links_and_protocols() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "1.2.3.4", HostType::Ipv4, 443, 10).await;
        seed_link(&mut conn, 1, 1002, 20).await;

        // The fixture seeded with raw writes: make the stored keys follow.
        db.repair_endpoint_ranks().await.expect("ranks");

        let rows = rows_of(&db, &req(LinkDomain::All, ts(0))).await;
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.endpoint.id, EndpointId::new(1));
        assert_eq!(row.links.len(), 2, "both links present");
        assert_eq!(row.protocols.len(), 2, "protocols map built from links");
        assert!(
            row.protocols.contains_key(&ProtocolId::new(1001)),
            "protocol 1001 included"
        );
        assert!(
            row.protocols.contains_key(&ProtocolId::new(1002)),
            "protocol 1002 included"
        );
        // Newest link first (untested tier, recency order).
        assert_eq!(row.links[0].protocol_id, ProtocolId::new(1002));
        assert_eq!(row.links[1].protocol_id, ProtocolId::new(1001));

        // active_protocol resolves through the map.
        let (link, proto) = row.active_protocol().expect("active protocol");
        assert_eq!(link.protocol_id, ProtocolId::new(1002));
        assert_eq!(proto.proto_kind, ProtocolKind::Vless);
    }

    #[tokio::test]
    async fn group_filter_and_links() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "192.168.1.1", HostType::Ipv4, 8080, 100).await;

        // Link endpoint 1 to two groups.
        toasty::create!(EndpointGroup {
            endpoint_id: EndpointId::new(1),
            group_id: "source-a".to_string(),
            last_seen_at: ts(100),
        })
        .exec(&mut conn)
        .await
        .expect("link group a");
        toasty::create!(EndpointGroup {
            endpoint_id: EndpointId::new(1),
            group_id: "source-b".to_string(),
            last_seen_at: ts(100),
        })
        .exec(&mut conn)
        .await
        .expect("link group b");

        let group = |id: &str| crate::profiles_query::PageRequest {
            group_id: Some(id.to_string()),
            ..req(LinkDomain::All, ts(0))
        };
        // The fixture seeded with raw writes: make the stored keys follow.
        db.repair_endpoint_ranks().await.expect("ranks");
        assert_eq!(ids(&db, &group("source-a")).await, vec![1]);
        assert_eq!(ids(&db, &group("source-b")).await, vec![1]);
        assert!(
            ids(&db, &group("source-c")).await.is_empty(),
            "unlinked group matches nothing"
        );
    }

    #[tokio::test]
    async fn get_endpoint_by_id_and_protocol() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 7, 3001, "10.0.0.1", HostType::Ipv4, 53, 100).await;

        let row = db.get_endpoint(EndpointId::new(7)).await.expect("get");
        assert!(
            row.as_ref().expect("row").endpoint.domain.is_empty(),
            "a literal IP host has no domain"
        );
        assert_eq!(row.unwrap().links.len(), 1);

        let by_proto = db
            .get_endpoint_by_protocol_id(ProtocolId::new(3001))
            .await
            .expect("by protocol");
        assert_eq!(by_proto.expect("row").endpoint.id, EndpointId::new(7));

        assert!(
            db.get_endpoint(EndpointId::new(999))
                .await
                .expect("missing")
                .is_none()
        );
        assert!(
            db.get_endpoint_by_protocol_id(ProtocolId::new(9999))
                .await
                .expect("missing")
                .is_none()
        );
    }

    /// A DNS endpoint the PROBE REACHED is not "unresolved" — the probe
    /// dials the name and the OS resolves it, without persisting the
    /// resolution. So a measured link on a DNS host with no address rows keeps
    /// its MEASUREMENT's band.
    ///
    /// Before the correction the band said 15 ("DNS unresolved") for such a
    /// link — and band 15 sits BELOW every real-error band (13), so a working
    /// server sorted below the failures. That is the ordering law inverted,
    /// and it is what the 2026-10-22 report saw.
    #[tokio::test]
    async fn a_measured_dns_link_is_not_sunk_to_the_dns_band() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");

        toasty::create!(Endpoint {
            created_at: 0,
            id: EndpointId::new(1),
            domain: Endpoint::derive_domain("unresolved.example", HostType::Dns).0,
            sub_domain: Endpoint::derive_domain("unresolved.example", HostType::Dns).1,
            port: 443,
            ports: Vec::<u16>::new(),
            // no address rows -> the address set is empty
        })
        .exec(&mut conn)
        .await
        .expect("endpoint");

        for (pid, last_seen) in [(1001, 1), (1002, 2)] {
            toasty::create!(Protocol {
                testability: 2,
                reason_code: None,
                created_at: 0,
                id: ProtocolId::new(pid),
                sig: pid,
                proto_kind: ProtocolKind::Vless,
                transport: tcp_transport(),
                security: no_security(),
                config: Deferred::from(crate::codec::Bin(vless_config())),
            })
            .exec(&mut conn)
            .await
            .expect("protocol");
            toasty::create!(ProfileStats {
                created_at: 0,
                updated_at: 0,
                protocol_id: ProtocolId::new(pid),
                endpoint_id: EndpointId::new(1),
                last_seen_at: ts(last_seen),
                latency: Latency::real_with_ip(10, None),
                stab_mask: 0,
                stab_len: 0,
                traffic: zero_traffic(),
            })
            .exec(&mut conn)
            .await
            .expect("link");
        }

        // The fixture seeded with raw writes: make the stored keys follow.
        db.repair_endpoint_ranks().await.expect("ranks");

        let rows = rows_of(&db, &req(LinkDomain::All, ts(0))).await;
        let row = &rows[0];
        // The MEASURED links keep the real bands (0..=5): a 10 ms real delay
        // is bin 0. Recency decides between the two.
        assert_eq!(row.links[0].protocol_id, ProtocolId::new(1002));
        assert_eq!(row.links[1].protocol_id, ProtocolId::new(1001));
        assert_eq!(
            row.best_test_priority_key(true).unwrap().0,
            0,
            "a measured DNS link keeps its real band — it is not 'unresolved'"
        );
    }

    #[tokio::test]
    async fn open_reopen_preserves_data() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("reopen.db");

        let db = Database::open(&path).await.expect("open");
        let mut conn = db.connection().await.expect("connection");
        toasty::create!(Endpoint {
            created_at: 0,
            id: EndpointId::new(77),
            domain: Endpoint::derive_domain("1.1.1.1", HostType::Ipv4).0,
            sub_domain: Endpoint::derive_domain("1.1.1.1", HostType::Ipv4).1,
            port: 443,
            ports: Vec::<u16>::new(),
        })
        .exec(&mut conn)
        .await
        .expect("create endpoint");
        drop(conn);
        drop(db);

        // Reopen must NOT wipe: the schema tag skips push_schema.
        let db2 = Database::open(&path).await.expect("reopen");
        let mut conn = db2.connection().await.expect("connection");
        let endpoint = Endpoint::filter_by_id(EndpointId::new(77))
            .first()
            .exec(&mut conn)
            .await
            .expect("read");
        assert_eq!(endpoint.expect("endpoint").domain, "");
    }

    /// A file the engine cannot open must NOT be deleted.
    ///
    /// The old recovery branch wiped and recreated the file on ANY open
    /// failure, which destroyed a live 12 MB feed when a second instance
    /// opened it (2026-11-10 incident). The only wipe left is the explicit
    /// incompatible-schema verdict; a corrupt file must surface as an error
    /// with its bytes intact.
    #[tokio::test]
    async fn a_failed_open_leaves_the_file_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("garbage.db");
        let garbage = b"this is not a sqlite database".to_vec();
        std::fs::write(&path, &garbage).expect("write garbage");

        let opened = Database::open(&path).await;
        assert!(opened.is_err(), "a corrupt file must fail to open");
        drop(opened);

        assert_eq!(
            std::fs::read(&path).expect("read back"),
            garbage,
            "a failed open must leave the file bytes untouched"
        );
    }

    #[tokio::test]
    async fn open_recreates_incompatible_schema() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pre8.db");

        // Build a database with a pre-T8 `endpoints` table (old 9-table
        // shape) — push_schema cannot run on it.
        {
            let driver = crate::driver::Turso::file(&path);
            let db = toasty::Db::builder()
                .models(toasty::models!(ScratchOnly))
                .build(driver)
                .await
                .expect("build db");
            db.push_schema().await.expect("push schema");
            let mut conn = db.connection().await.expect("connection");
            toasty::sql::statement("CREATE TABLE endpoints (id INTEGER PRIMARY KEY, host TEXT)")
                .exec(&mut conn)
                .await
                .expect("old endpoints table");
        }

        let db = Database::open(&path).await.expect("open recreates schema");
        let mut conn = db.connection().await.expect("connection");
        let rows = toasty::sql::query(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'profile_stats'",
        )
        .exec(&mut conn)
        .await
        .expect("check new table");
        assert_eq!(
            first_i64(&rows).expect("count"),
            1,
            "open() must recreate with the 7-table schema"
        );
    }
    /// Create a database file already in WAL mode, tagged with the CURRENT
    /// schema version so the reopen under test takes the "existing WAL file"
    /// path rather than the wipe path. A hardcoded older tag turns this into a
    /// different test the moment the tag moves — which is exactly what happened
    /// when it was pinned to 13.
    ///
    /// Its own function so the connection and the database are released on
    /// return: the reopen below needs the file free, and the caller reads far
    /// more naturally than an inline scope.
    ///
    /// `significant_drop_tightening` is silenced here rather than obeyed: it
    /// reports the `driver` temporary as "dropped at the end of its contained
    /// scope", but `driver` is MOVED into `try_open_db` and no such temporary
    /// survives — and both handles are already dropped explicitly on the last
    /// two lines, which is the whole of the lint's intent.
    #[allow(clippy::significant_drop_tightening)]
    async fn seed_wal_file(path: &std::path::Path) {
        let driver = crate::driver::Turso::file(path);
        let db = Database::try_open_db(driver).await.expect("initial db");
        db.push_schema().await.expect("initial schema");
        let mut conn = db.connection().await.expect("initial connection");
        toasty::sql::query("PRAGMA journal_mode='wal'")
            .exec(&mut conn)
            .await
            .expect("set WAL");
        toasty::sql::query(format!("PRAGMA user_version = {SCHEMA_VERSION}"))
            .exec(&mut conn)
            .await
            .expect("set schema tag");
        // The caller reopens this path immediately, so both handles are released
        // HERE rather than wherever the compiler happens to end the function.
        drop(conn);
        drop(db);
    }

    #[tokio::test]
    async fn existing_wal_file_stays_wal_and_reopens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wal.db");
        seed_wal_file(&path).await;
        let db = Database::open(&path).await.expect("reopen WAL db");
        assert!(!db.uses_concurrent_writes());
        let mut conn = db.connection().await.expect("WAL connection");
        let rows = toasty::sql::query("PRAGMA journal_mode")
            .exec(&mut conn)
            .await
            .expect("read mode");
        let mode = rows.first().and_then(|value| match value {
            toasty::stmt::Value::Record(fields) => fields.first().and_then(|field| match field {
                toasty::stmt::Value::String(mode) => Some(mode.as_str()),
                _ => None,
            }),
            _ => None,
        });
        assert_eq!(mode, Some("wal"));
    }
    #[tokio::test]
    async fn mvcc_schema_wipe_removes_log_sidecar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mvcc-stale.db");
        {
            let db = Database::open_with_concurrent_writes(&path, true)
                .await
                .expect("initial MVCC db");
            let mut conn = db.connection().await.expect("connection");
            toasty::sql::query("PRAGMA user_version=8")
                .exec(&mut conn)
                .await
                .expect("set stale tag");
        }
        let db = Database::open_with_concurrent_writes(&path, true)
            .await
            .expect("recreate MVCC db");
        assert!(db.uses_concurrent_writes());
    }

    #[derive(Debug, toasty::Model)]
    struct ScratchOnly {
        #[key]
        id: i64,
    }

    #[tokio::test]
    async fn groups_due_update_respects_refresh_interval() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let now = jiff::Timestamp::now();
        let hour_ago = now
            .checked_sub(jiff::Span::new().hours(1))
            .expect("subtract");

        // Due: never refreshed.
        toasty::create!(Group {
            id: "g-never".to_string(),
            name: Some("never".to_string()),
            url: Some("https://example.com/sub".to_string()),
            enabled: true,
        })
        .exec(&mut conn)
        .await
        .expect("group");

        // Due: refreshed 1h ago with a 30-minute interval (default is 1440).
        toasty::create!(Group {
            id: "g-due".to_string(),
            name: Some("due".to_string()),
            url: Some("https://example.com/sub2".to_string()),
            enabled: true,
            refresh_interval: Some(30),
            last_refreshed: Some(hour_ago.as_second()),
        })
        .exec(&mut conn)
        .await
        .expect("group");

        // Not due: refreshed now.
        toasty::create!(Group {
            id: "g-fresh".to_string(),
            name: Some("fresh".to_string()),
            url: Some("https://example.com/sub3".to_string()),
            enabled: true,
            last_refreshed: Some(now.as_second()),
        })
        .exec(&mut conn)
        .await
        .expect("group");

        // Not due: disabled.
        toasty::create!(Group {
            id: "g-off".to_string(),
            name: Some("off".to_string()),
            url: Some("https://example.com/sub4".to_string()),
            enabled: false,
        })
        .exec(&mut conn)
        .await
        .expect("group");

        // Not due: no url.
        toasty::create!(Group {
            id: "g-nourl".to_string(),
            name: Some("nourl".to_string()),
            url: None,
            enabled: true,
        })
        .exec(&mut conn)
        .await
        .expect("group");

        let due = db.get_groups_due_update().await.expect("due");
        let mut due_ids: Vec<&str> = due.iter().map(|g| g.id.as_str()).collect();
        due_ids.sort_unstable();
        assert_eq!(due_ids, vec!["g-due", "g-never"]);
    }

    #[tokio::test]
    async fn dns_sources_due_update_respects_refresh_interval() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let now = jiff::Timestamp::now();
        let hour_ago = now
            .checked_sub(jiff::Span::new().hours(1))
            .expect("subtract");
        let eight_days_ago = now
            .checked_sub(jiff::Span::new().hours(8 * 24))
            .expect("subtract");

        // Due: never refreshed.
        toasty::create!(DnsSource {
            id: "d-never".to_string(),
            name: Some("never".to_string()),
            url: "https://example.com/a".to_string(),
            enabled: true,
        })
        .exec(&mut conn)
        .await
        .expect("source");

        // Due: refreshed 1h ago with a 30-minute interval.
        toasty::create!(DnsSource {
            id: "d-due".to_string(),
            name: Some("due".to_string()),
            url: "https://example.com/b".to_string(),
            enabled: true,
            refresh_interval: Some(30),
            last_refreshed: Some(hour_ago.as_second()),
        })
        .exec(&mut conn)
        .await
        .expect("source");

        // Not due: refreshed now, default 7-day interval.
        toasty::create!(DnsSource {
            id: "d-fresh".to_string(),
            name: Some("fresh".to_string()),
            url: "https://example.com/c".to_string(),
            enabled: true,
            last_refreshed: Some(now.as_second()),
        })
        .exec(&mut conn)
        .await
        .expect("source");

        // Due: older than the 7-day default when no interval was stored.
        toasty::create!(DnsSource {
            id: "d-old".to_string(),
            name: Some("old".to_string()),
            url: "https://example.com/d".to_string(),
            enabled: true,
            last_refreshed: Some(eight_days_ago.as_second()),
        })
        .exec(&mut conn)
        .await
        .expect("source");

        // Not due: disabled.
        toasty::create!(DnsSource {
            id: "d-off".to_string(),
            name: Some("off".to_string()),
            url: "https://example.com/e".to_string(),
            enabled: false,
        })
        .exec(&mut conn)
        .await
        .expect("source");

        let due = db.get_dns_sources_due_update().await.expect("due");
        let mut due_ids: Vec<&str> = due.iter().map(|s| s.id.as_str()).collect();
        due_ids.sort_unstable();
        assert_eq!(due_ids, vec!["d-due", "d-never", "d-old"]);
    }

    #[tokio::test]
    async fn dns_settings_and_routing_rules_roundtrip() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");

        assert!(db.get_dns_settings().await.expect("empty").is_none());

        toasty::create!(DnsSetting {
            id: "dns-1".to_string(),
            name: Some("main".to_string()),
            servers: ["1.1.1.1".to_string()],
            hosts: Vec::<String>::new(),
            disable_cache: true,
            disable_fallback: false,
        })
        .exec(&mut conn)
        .await
        .expect("dns setting");

        let dns = db.get_dns_settings().await.expect("dns").expect("row");
        assert_eq!(dns.servers, vec!["1.1.1.1".to_string()]);
        assert!(dns.disable_cache);

        toasty::create!(RoutingRule {
            id: "rule-1".to_string(),
            r#type: 0,
            domains: ["example.com".to_string()],
            ips: Vec::<String>::new(),
            inbound_tags: Vec::<String>::new(),
            ports: [443],
            source_ports: Vec::<u16>::new(),
            protocols: Vec::<String>::new(),
            sort_order: Some(2),
        })
        .exec(&mut conn)
        .await
        .expect("routing rule");

        let rules = db.get_all_routing_rules().await.expect("rules");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].domains, vec!["example.com".to_string()]);
        assert_eq!(rules[0].ports, vec![443]);
    }

    #[tokio::test]
    async fn route_probes_roundtrip_and_dedupe() {
        let db = Database::in_memory().await.expect("in-memory db");

        // Absent row ⇒ empty vec, not an error.
        assert_eq!(db.get_route_probes().await.expect("absent").len(), 0);

        // Create path: case-insensitive dedupe keeps the first spelling.
        db.upsert_route_probes(vec![
            "A.example.com".to_string(),
            "b.Example.com".to_string(),
            "a.EXAMPLE.com".to_string(),
        ])
        .await
        .expect("upsert create");
        assert_eq!(
            db.get_route_probes().await.expect("probes"),
            vec!["A.example.com".to_string(), "b.Example.com".to_string(),],
            "deduped case-insensitively, first spelling kept"
        );

        // Update path: wholesale replacement of the singleton row.
        db.upsert_route_probes(vec!["c.example.com".to_string()])
            .await
            .expect("upsert update");
        assert_eq!(
            db.get_route_probes().await.expect("probes"),
            vec!["c.example.com".to_string()],
        );

        // Singleton: both upserts hit the same row.
        let mut conn = db.connection().await.expect("connection");
        let count = RouteProbes::all()
            .count()
            .exec(&mut conn)
            .await
            .expect("count");
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn route_probes_survive_reopen_via_schema_tag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("probes.db");

        let db = Database::open(&path).await.expect("open");
        db.upsert_route_probes(vec!["probe.example.com".to_string()])
            .await
            .expect("upsert");
        drop(db);

        // Reopen must NOT wipe (schema tag skips push_schema).
        let db2 = Database::open(&path).await.expect("reopen");
        assert_eq!(
            db2.get_route_probes().await.expect("probes"),
            vec!["probe.example.com".to_string()],
        );
    }

    /// `EndpointRow.active_link` respects a manual protocol override.
    #[tokio::test]
    async fn manual_override_shapes_active_link() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "10.10.10.10", HostType::Ipv4, 53, 10).await;
        seed_link(&mut conn, 1, 1002, 20).await;

        let row = db.get_endpoint(EndpointId::new(1)).await.expect("row");
        let mut row = row.expect("row");
        assert_eq!(
            row.active_link().unwrap().protocol_id,
            ProtocolId::new(1002)
        );

        row.endpoint.manual_protocol_override = Some(ProtocolId::new(1001));
        assert_eq!(
            row.active_link().unwrap().protocol_id,
            ProtocolId::new(1001)
        );

        // Override pointing at a missing protocol falls back to selection.
        row.endpoint.manual_protocol_override = Some(ProtocolId::new(999));
        assert_eq!(
            row.active_link().unwrap().protocol_id,
            ProtocolId::new(1002)
        );
    }

    // ── Typed writes (Task 10) ───────────────────────────────────────────

    /// An address literal, for the tests' write arguments.
    fn ip(text: &str) -> std::net::IpAddr {
        text.parse().expect("test address")
    }

    /// An endpoint's stored addresses, in the table's key order.
    async fn stored_ips(conn: &mut toasty::Connection, id: i64) -> Vec<std::net::IpAddr> {
        let mut rows = crate::endpoint_ip::load(conn, &[EndpointId::new(id)])
            .await
            .expect("read addresses");
        rows.remove(&EndpointId::new(id)).unwrap_or_default()
    }

    /// A full `Endpoint` struct for the typed write methods.
    fn endpoint_struct(id: i64, host: &str, host_type: HostType, port: u16) -> Endpoint {
        Endpoint {
            id: EndpointId::new(id),
            domain: Endpoint::derive_domain(host, host_type).0,
            sub_domain: Endpoint::derive_domain(host, host_type).1,
            port,
            ports: Vec::new(),
            last_source: None,
            manual_protocol_override: None,
            resolved_at: None,
            created_at: ts(0),
            links: Deferred::default(),
            group_links: Deferred::default(),
        }
    }

    /// A full `ProfileStats` struct for the typed write methods.
    fn link_struct(protocol_id: i64, endpoint_id: i64, last_seen: i64) -> ProfileStats {
        ProfileStats {
            protocol_id: ProtocolId::new(protocol_id),
            endpoint_id: EndpointId::new(endpoint_id),
            last_used_at: None,
            last_seen_at: ts(last_seen),
            latency: Latency::default(),
            speed_bps: None,
            error: None,
            purge_reason: None,
            stab_mask: 0,
            stab_len: 0,
            traffic: zero_traffic(),
            created_at: ts(0),
            updated_at: ts(0),
            version: 1,
            protocol: Deferred::default(),
            endpoint: Deferred::default(),
        }
    }

    /// A full, loaded `Protocol` struct (deferred JSON included) for
    /// `upsert_protocol`.
    fn protocol_struct(id: i64) -> Protocol {
        Protocol {
            testability: 2,
            reason_code: None,
            id: ProtocolId::new(id),
            sig: id,
            proto_kind: ProtocolKind::Vless,
            transport: tcp_transport(),
            security: no_security(),
            config: Deferred::from(crate::codec::Bin(vless_config())),
            created_at: ts(0),
            links: Deferred::default(),
        }
    }

    #[tokio::test]
    async fn upsert_endpoint_is_idempotent() {
        let db = Database::in_memory().await.expect("in-memory db");
        db.upsert_endpoint(&endpoint_struct(1, "a.example", HostType::Dns, 443))
            .await
            .expect("upsert");
        db.upsert_endpoint(&endpoint_struct(1, "b.example", HostType::Dns, 8443))
            .await
            .expect("upsert again");

        let mut conn = db.connection().await.expect("connection");
        let count = Endpoint::all()
            .count()
            .exec(&mut conn)
            .await
            .expect("count");
        assert_eq!(count, 1, "second upsert must not duplicate the row");

        let ep = Endpoint::filter_by_id(EndpointId::new(1))
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(
            ep.domain, "b.example",
            "identity fields refresh on re-upsert"
        );
        assert_eq!(ep.port, 8443);

        // Owned state (resolution cache, manual override) survives re-upserts.
        db.update_endpoint_resolution(EndpointId::new(1), vec![ip("1.1.1.1")], ts(77))
            .await
            .expect("resolve");
        db.set_manual_override(EndpointId::new(1), Some(ProtocolId::new(99)))
            .await
            .expect("override");
        db.upsert_endpoint(&endpoint_struct(1, "9.9.9.9", HostType::Ipv4, 8443))
            .await
            .expect("upsert after resolution");
        let ep = Endpoint::filter_by_id(EndpointId::new(1))
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(
            stored_ips(&mut conn, 1).await,
            vec![ip("1.1.1.1")],
            "the address set survives a re-upsert of the endpoint row"
        );
        assert_eq!(ep.resolved_at, Some(ts(77)));
        assert_eq!(
            ep.manual_protocol_override,
            Some(ProtocolId::new(99)),
            "manual override preserved"
        );
    }

    /// A re-import of an existing link is a NO-OP: the feed listing it again
    /// must not move the probe-owned `last_seen_at` clock or rewrite the row.
    /// Import presence is recorded on `endpoint_groups.last_seen_at` instead.
    #[tokio::test]
    async fn reimport_does_not_move_last_seen_or_updated() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");

        let first = link_struct(1001, 1, 100);
        db.upsert_link(&first).await.expect("link");
        let before = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");

        let fresh = link_struct(1001, 1, 200);
        let mut tx = conn.transaction().await.expect("tx");
        upsert_links_bulk(&mut tx, std::slice::from_ref(&fresh))
            .await
            .expect("bulk upsert");
        tx.commit().await.expect("commit");

        let after = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(after.last_seen_at, before.last_seen_at, "probe-owned clock");
        assert_eq!(after.updated_at, before.updated_at, "no row rewrite");
    }

    #[tokio::test]
    async fn import_refresh_preserves_result_and_traffic() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");

        let mut probed = link_struct(1001, 1, 100);
        probed.latency = Latency::fast(42);
        probed.error = Some(crate::models_toasty::ErrorInfo {
            stage: None,
            cause: None,
            kind: crate::models_toasty::ProfileErr::Real,
            text: "timeout on tcp dial".to_string(),
        });
        probed.traffic = TrafficStats {
            today_up: 7,
            today_down: 9,
            total_up: 11,
            total_down: 13,
        };
        db.upsert_link(&probed).await.expect("probed link");

        // A subscription refresh re-persists the link from a fresh parse: its
        // snapshot carries no measurement and zeroed counters. A conflicting
        // row is left untouched (presence lives on `endpoint_groups`).
        let fresh = link_struct(1001, 1, 200);
        let mut tx = conn.transaction().await.expect("tx");
        upsert_links_bulk(&mut tx, std::slice::from_ref(&fresh))
            .await
            .expect("bulk upsert");
        tx.commit().await.expect("commit");

        let stored = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(
            stored.latency,
            Latency::fast(42),
            "a measurement survives an import refresh"
        );
        assert!(
            stored.error.is_some(),
            "a failure marker survives an import refresh"
        );
        assert_eq!(
            (
                stored.traffic.today_up,
                stored.traffic.today_down,
                stored.traffic.total_up,
                stored.traffic.total_down
            ),
            (7, 9, 11, 13),
            "traffic counters survive an import refresh"
        );
        assert_eq!(
            stored.last_seen_at,
            ts(100),
            "a re-import does not move the probe-owned clock"
        );
    }

    /// Spec S1's pair must survive the SQL seam, not just `apply_test_result`
    /// (the unit test in `ops::events` asserts the struct and never reaches
    /// SQLite — 0 of 124 392 rows carried a pair on 2026-11-20 because the
    /// shared writer's column list had no `error_stage`/`error_cause`).
    #[tokio::test]
    async fn link_upsert_persists_the_failure_pair() {
        use crate::models_toasty::{ErrorInfo, FailureCause, FailureStage, ProfileErr};

        async fn read_row(conn: &mut toasty::Connection) -> ProfileStats {
            ProfileStats::filter_by_protocol_id_and_endpoint_id(
                ProtocolId::new(1001),
                EndpointId::new(1),
            )
            .first()
            .exec(conn)
            .await
            .expect("read")
            .expect("row")
        }

        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");

        let mut probed = link_struct(1001, 1, 100);
        probed.error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "timeout on probe attempt (limit 5s)".to_string(),
            stage: Some(FailureStage::Dial),
            cause: Some(FailureCause::Timeout),
        });
        db.upsert_link(&probed).await.expect("probed link");

        let stored = read_row(&mut conn).await;
        let marker = stored.error.as_ref().expect("marker");
        assert_eq!(marker.stage, Some(FailureStage::Dial));
        assert_eq!(marker.cause, Some(FailureCause::Timeout));

        // The patch writer's RESULT group must move the pair too: a
        // bulk-upsert-only column would be overwritten back to NULL here.
        let mut patch = stored.clone();
        patch.error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "HTTP error: 409 Conflict".to_string(),
            stage: Some(FailureStage::Transport),
            cause: Some(FailureCause::Status),
        });
        db.apply_link_patches(&[LinkPatch {
            link: patch,
            groups: LinkGroups::RESULT,
        }])
        .await
        .expect("patch");

        let stored = read_row(&mut conn).await;
        let marker = stored.error.as_ref().expect("marker");
        assert_eq!(marker.stage, Some(FailureStage::Transport));
        assert_eq!(marker.cause, Some(FailureCause::Status));

        // A success clears both columns with the marker.
        let mut cleared = stored.clone();
        cleared.error = None;
        db.apply_link_patches(&[LinkPatch {
            link: cleared,
            groups: LinkGroups::RESULT,
        }])
        .await
        .expect("clear");

        let stored = read_row(&mut conn).await;
        assert!(stored.error.is_none(), "the success clears the marker");
        let mut conn = db.connection().await.expect("conn");
        let rows = toasty::sql::query("SELECT error_stage, error_cause FROM profile_stats")
            .exec(&mut conn)
            .await
            .expect("raw read");
        let nulls = rows.iter().all(|row| match row {
            toasty::stmt::Value::Record(record) => record
                .fields
                .iter()
                .all(|v| matches!(v, toasty::stmt::Value::Null)),
            _ => false,
        });
        assert!(nulls, "both columns are NULL after the clear");
    }

    #[tokio::test]
    async fn import_insert_writes_the_whole_snapshot() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");

        let mut snapshot = link_struct(1001, 1, 300);
        snapshot.traffic = TrafficStats {
            today_up: 1,
            today_down: 2,
            total_up: 3,
            total_down: 4,
        };
        let mut tx = conn.transaction().await.expect("tx");
        upsert_links_bulk(&mut tx, std::slice::from_ref(&snapshot))
            .await
            .expect("bulk upsert");
        tx.commit().await.expect("commit");

        let stored = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(
            stored.traffic.total_down, 4,
            "a first insert stores the caller's snapshot"
        );
    }

    #[tokio::test]
    async fn upsert_link_is_idempotent_and_updates_fields() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");

        let mut link = link_struct(1001, 1, 100);
        link.traffic = TrafficStats {
            today_up: 5,
            today_down: 6,
            total_up: 7,
            total_down: 8,
        };
        db.upsert_link(&link).await.expect("upsert link");
        db.upsert_link(&link).await.expect("upsert link again");

        let count = ProfileStats::all()
            .count()
            .exec(&mut conn)
            .await
            .expect("count");
        assert_eq!(count, 1, "composite-key upsert must not duplicate");

        // Second upsert replaces the result-state fields (e.g. latency).
        link.latency = Latency::fast(42);
        link.last_seen_at = ts(200);
        db.upsert_link(&link)
            .await
            .expect("upsert link with latency");

        let stored = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(stored.latency, Latency::fast(42));
        assert_eq!(stored.last_seen_at, ts(200));
        assert_eq!(stored.traffic, link.traffic);
    }

    #[tokio::test]
    async fn upsert_link_preserves_activity_state() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        db.upsert_endpoint(&endpoint_struct(1, "1.2.3.4", HostType::Ipv4, 443))
            .await
            .expect("endpoint");
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");

        db.upsert_link(&link_struct(1001, 1, 100))
            .await
            .expect("upsert link");
        db.update_last_used(ProtocolId::new(1001), EndpointId::new(1), ts(300))
            .await
            .expect("last used");

        // A re-upsert must not clobber the activity state.
        db.upsert_link(&link_struct(1001, 1, 150))
            .await
            .expect("re-upsert");

        let stored = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(
            stored.last_used_at,
            Some(ts(300)),
            "activity timestamp survives upsert"
        );
        assert_eq!(
            stored.last_seen_at,
            ts(150),
            "link last_seen replaces on upsert"
        );
    }

    #[tokio::test]
    async fn upsert_protocol_rejects_unloaded_config() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        toasty::create!(Protocol {
            testability: 2,
            reason_code: None,
            created_at: 0,
            id: ProtocolId::new(1001),
            sig: 1001,
            proto_kind: ProtocolKind::Vless,
            transport: tcp_transport(),
            security: no_security(),
            config: Deferred::from(crate::codec::Bin(vless_config())),
        })
        .exec(&mut conn)
        .await
        .expect("protocol");

        // A default read leaves the deferred JSON unloaded (the crate's own
        // read paths never include it) — upserting must fail with an error
        // instead of panicking on `.get()`.
        let loaded = Protocol::filter_by_id(ProtocolId::new(1001))
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert!(loaded.config.is_unloaded(), "config deferred by default");

        let err = db
            .upsert_protocol(&loaded)
            .await
            .expect_err("unloaded config must be rejected, not panic");
        assert!(
            err.to_string().contains("not loaded"),
            "error explains the unloaded state: {err}"
        );

        // A freshly-built struct with loaded config still upserts fine.
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("loaded protocol upserts");
    }

    /// Schema v25 (issue 020): a link whose endpoint does not exist is now
    /// refused by the foreign key instead of living forever. Before v25 the
    /// schema declared no `REFERENCES` at all, so `PRAGMA foreign_keys=ON` was
    /// inert and this insert succeeded silently.
    #[tokio::test]
    async fn a_link_for_a_deleted_endpoint_is_refused_by_the_foreign_key() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "1.2.3.4", HostType::Ipv4, 443, 10).await;

        let err = toasty::sql::statement(
            "INSERT INTO profile_stats (protocol_id, endpoint_id, last_seen_at, \
             created_at, updated_at, version, stab_mask, stab_len, \
             traffic_today_up, traffic_today_down, traffic_total_up, traffic_total_down) \
             VALUES (1001, 999, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0)",
        )
        .exec(&mut conn)
        .await
        .expect_err("an orphan link must be refused");
        assert!(
            crate::retry::is_foreign_key_error(&DatabaseError::Generic(err.to_string())),
            "the refusal is the FK, not a shape error: {err}"
        );

        // The purge itself still works with the constraint in place.
        let deleted = db.purge_expired(100).await.expect("purge");
        assert_eq!(deleted, 1, "the stale endpoint is purged");
    }

    /// A flush whose endpoint was deleted mid-batch must not recreate the
    /// orphan: the upsert inserts what it cannot update, so the sweep runs in
    /// the same transaction (review, 2026-11-23).
    #[tokio::test]
    async fn a_patch_for_a_deleted_endpoint_does_not_leave_a_link() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        db.apply_link_patches(&[LinkPatch {
            link: link_struct(1001, 999, 10),
            groups: LinkGroups::RESULT,
        }])
        .await
        .expect("patch");

        let rows = toasty::sql::query("SELECT COUNT(*) FROM profile_stats WHERE endpoint_id = 999")
            .exec(&mut conn)
            .await
            .expect("count");
        let count = rows.iter().find_map(|row| match row {
            toasty_core::stmt::Value::Record(r) => r.fields.first().cloned(),
            _ => None,
        });
        assert!(
            matches!(count, Some(toasty_core::stmt::Value::I64(0))),
            "no orphan row: {count:?}"
        );
    }

    #[tokio::test]
    async fn update_last_used_sets_only_the_intent_column() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "1.2.3.4", HostType::Ipv4, 443, 10).await;

        db.update_last_used(ProtocolId::new(1001), EndpointId::new(1), ts(500))
            .await
            .expect("update");

        let link = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(link.last_used_at, Some(ts(500)));
        assert_ne!(
            link.last_seen_at,
            ts(500),
            "initiation is intent, not proof: the liveness clock must not move"
        );

        db.record_link_alive(ProtocolId::new(1001), EndpointId::new(1), ts(600))
            .await
            .expect("record proof");
        let link = ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(1001),
            EndpointId::new(1),
        )
        .first()
        .exec(&mut conn)
        .await
        .expect("read")
        .expect("row");
        assert_eq!(
            link.last_seen_at,
            ts(600),
            "a built session is proof and moves the liveness clock"
        );
    }

    #[tokio::test]
    async fn update_endpoint_resolution_sets_cache() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;

        db.update_endpoint_resolution(
            EndpointId::new(1),
            vec![ip("1.1.1.1"), ip("2.2.2.2")],
            ts(100),
        )
        .await
        .expect("resolve");

        let ep = Endpoint::filter_by_id(EndpointId::new(1))
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(
            stored_ips(&mut conn, 1).await,
            vec![ip("1.1.1.1"), ip("2.2.2.2")],
            "key order == address order, not the order the resolver printed"
        );
        assert_eq!(ep.resolved_at, Some(ts(100)));
    }

    #[tokio::test]
    async fn stored_country_survives_re_resolution() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;

        db.update_endpoint_resolution(
            EndpointId::new(1),
            vec![ip("1.1.1.1"), ip("2.2.2.2")],
            ts(100),
        )
        .await
        .expect("resolve");
        db.set_endpoint_ip_country(EndpointId::new(1), ip("1.1.1.1"), "US")
            .await
            .expect("country");

        // A re-resolution keeps the country of an address that is still
        // present — the whole point of storing it — and drops the address
        // that is gone.
        db.update_endpoint_resolution(
            EndpointId::new(1),
            vec![ip("1.1.1.1"), ip("3.3.3.3")],
            ts(200),
        )
        .await
        .expect("re-resolve");

        let resolved = db
            .endpoint_resolutions(&[EndpointId::new(1)])
            .await
            .expect("read");
        assert_eq!(
            resolved
                .get(&EndpointId::new(1))
                .cloned()
                .unwrap_or_default(),
            vec![
                (ip("1.1.1.1"), Some("US".to_string())),
                (ip("3.3.3.3"), None)
            ],
        );
    }

    #[tokio::test]
    async fn resolution_batch_writes_every_endpoint() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        for (id, host) in [
            (1i64, "one.example"),
            (2, "two.example"),
            (3, "three.example"),
        ] {
            seed_endpoint(&mut conn, id, 1000 + id, host, HostType::Dns, 443, 10).await;
        }

        db.update_endpoint_resolutions(&[])
            .await
            .expect("empty batch is a no-op");

        db.update_endpoint_resolutions(&[
            (
                EndpointId::new(1),
                vec![ip("2.2.2.2"), ip("1.1.1.1")],
                ts(100),
            ),
            (EndpointId::new(2), vec![ip("10.0.0.1")], ts(101)),
            (EndpointId::new(3), vec![ip("2001:db8::1")], ts(102)),
        ])
        .await
        .expect("batch");

        for (id, at, ips) in [
            (1i64, 100, vec![ip("1.1.1.1"), ip("2.2.2.2")]),
            (2, 101, vec![ip("10.0.0.1")]),
            (3, 102, vec![ip("2001:db8::1")]),
        ] {
            let ep = Endpoint::filter_by_id(EndpointId::new(id))
                .first()
                .exec(&mut conn)
                .await
                .expect("read")
                .expect("row");
            assert_eq!(
                ep.resolved_at,
                Some(ts(at)),
                "endpoint {id} keeps its own stamp"
            );
            assert_eq!(
                stored_ips(&mut conn, id).await,
                ips,
                "endpoint {id} keeps its own address set"
            );
        }
    }

    /// The address set is tier 5 of the ordering law, so the stored rank bin
    /// must move when the resolution lands: 15 is the DNS-unresolved band,
    /// 12 untested. Deleting the batch's rank refresh keeps every other
    /// resolution test green.
    #[tokio::test]
    async fn resolution_batch_moves_the_rank_out_of_the_dns_band() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;
        // The seed writes no rank row; materialize one first so the batch is
        // the only thing that can move it.
        db.refresh_endpoint_ranks(&[EndpointId::new(1)])
            .await
            .expect("seed rank");

        let before = bin_of(&mut conn, 1).await;
        db.update_endpoint_resolutions(&[(EndpointId::new(1), vec![ip("1.1.1.1")], ts(100))])
            .await
            .expect("batch");
        let after = bin_of(&mut conn, 1).await;

        assert_eq!(before, 15, "no stored address = the DNS-unresolved band");
        assert_eq!(after, 12, "the resolved address leaves that band");
    }

    async fn bin_of(conn: &mut toasty::Connection, id: i64) -> i64 {
        EndpointRank::filter_by_endpoint_id(EndpointId::new(id))
            .first()
            .exec(conn)
            .await
            .expect("read")
            .expect("rank row")
            .bin
    }

    /// A batch past the chunk size must write its TAIL chunk too — the
    /// chunk loop is the only thing standing between a 65-endpoint flush and
    /// a silently dropped last endpoint.
    #[tokio::test]
    async fn resolution_batch_spans_the_chunk_size() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let ids: Vec<i64> = (1..=65).collect();
        for id in &ids {
            seed_endpoint(
                &mut conn,
                *id,
                1000 + id,
                "dns.example",
                HostType::Dns,
                443,
                10,
            )
            .await;
        }

        let rows: Vec<_> = ids
            .iter()
            .map(|id| (EndpointId::new(*id), vec![ip("1.1.1.1")], ts(*id)))
            .collect();
        db.update_endpoint_resolutions(&rows).await.expect("batch");

        for id in &ids {
            let ep = Endpoint::filter_by_id(EndpointId::new(*id))
                .first()
                .exec(&mut conn)
                .await
                .expect("read")
                .expect("row");
            assert_eq!(ep.resolved_at, Some(ts(*id)), "endpoint {id}");
        }
        assert_eq!(
            stored_ips(&mut conn, 65).await,
            vec![ip("1.1.1.1")],
            "the tail chunk's address set lands too"
        );
    }

    /// Issue 069: the retry belongs INSIDE the chunk loop. A busy chunk must
    /// retry only its own rows — a committed chunk that is written a second
    /// time poisons the batch here, which is exactly what the old whole-batch
    /// ladder did (up to six runs of every committed chunk).
    #[tokio::test]
    async fn a_busy_chunk_retries_without_rewriting_a_committed_one() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        // Two chunks: the first 64 rows, then one tail row. The ids sit in a
        // private range: the injection is process-global, and sharing an id
        // with a test running in parallel would poison ITS chunk.
        let ids: Vec<i64> = (500_001..=500_064).collect();
        for id in &ids {
            seed_endpoint(
                &mut conn,
                *id,
                1000 + id,
                "dns.example",
                HostType::Dns,
                443,
                10,
            )
            .await;
        }
        let tail = 90_001i64;
        seed_endpoint(
            &mut conn,
            tail,
            90_001,
            "tail.example",
            HostType::Dns,
            443,
            10,
        )
        .await;

        // The first chunk's row poisons a SECOND write of that chunk; the tail
        // chunk reports busy once.
        resolution_injection::arm(500_001, tail);
        let mut rows: Vec<_> = ids
            .iter()
            .map(|id| (EndpointId::new(*id), vec![ip("1.1.1.1")], ts(*id)))
            .collect();
        rows.push((EndpointId::new(tail), vec![ip("2.2.2.2")], ts(999)));
        let result = db.update_endpoint_resolutions(&rows).await;
        resolution_injection::disarm();
        result.expect("a busy chunk retries itself, not the whole batch");

        let ep = Endpoint::filter_by_id(EndpointId::new(tail))
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(ep.resolved_at, Some(ts(999)), "the retried chunk landed");
    }

    /// The bulk path must go through `endpoint_ip::replace` (not a plain
    /// insert): a re-resolution keeps the country of an address that survives.
    #[tokio::test]
    async fn resolution_batch_keeps_stored_countries() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;

        db.update_endpoint_resolutions(&[(
            EndpointId::new(1),
            vec![ip("1.1.1.1"), ip("2.2.2.2")],
            ts(100),
        )])
        .await
        .expect("resolve");
        db.set_endpoint_ip_country(EndpointId::new(1), ip("1.1.1.1"), "US")
            .await
            .expect("country");

        db.update_endpoint_resolutions(&[(
            EndpointId::new(1),
            vec![ip("1.1.1.1"), ip("3.3.3.3")],
            ts(200),
        )])
        .await
        .expect("re-resolve");

        let resolved = db
            .endpoint_resolutions(&[EndpointId::new(1)])
            .await
            .expect("read");
        assert_eq!(
            resolved
                .get(&EndpointId::new(1))
                .cloned()
                .unwrap_or_default(),
            vec![
                (ip("1.1.1.1"), Some("US".to_string())),
                (ip("3.3.3.3"), None)
            ],
        );
    }

    #[tokio::test]
    async fn country_writes_before_the_address_row_exists() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;

        // The geo step can finish before the resolution event's write lands
        // (they are separate tasks): the country must create the row rather
        // than be dropped.
        db.set_endpoint_ip_country(EndpointId::new(1), ip("9.9.9.9"), "DE")
            .await
            .expect("country first");
        db.update_endpoint_resolution(EndpointId::new(1), vec![ip("9.9.9.9")], ts(100))
            .await
            .expect("resolve second");

        let resolved = db
            .endpoint_resolutions(&[EndpointId::new(1)])
            .await
            .expect("read");
        assert_eq!(
            resolved
                .get(&EndpointId::new(1))
                .cloned()
                .unwrap_or_default(),
            vec![(ip("9.9.9.9"), Some("DE".to_string()))],
        );
    }

    #[tokio::test]
    async fn country_batch_writes_every_row() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;
        db.update_endpoint_resolution(
            EndpointId::new(1),
            vec![ip("1.1.1.1"), ip("2.2.2.2"), ip("3.3.3.3")],
            ts(100),
        )
        .await
        .expect("resolve");

        db.set_endpoint_ip_countries(&[
            (EndpointId::new(1), ip("1.1.1.1"), "US".to_string()),
            (EndpointId::new(1), ip("2.2.2.2"), "DE".to_string()),
            (EndpointId::new(1), ip("3.3.3.3"), "JP".to_string()),
        ])
        .await
        .expect("batch");

        let resolved = db
            .endpoint_resolutions(&[EndpointId::new(1)])
            .await
            .expect("read");
        assert_eq!(
            resolved
                .get(&EndpointId::new(1))
                .cloned()
                .unwrap_or_default(),
            vec![
                (ip("1.1.1.1"), Some("US".to_string())),
                (ip("2.2.2.2"), Some("DE".to_string())),
                (ip("3.3.3.3"), Some("JP".to_string())),
            ],
            "every row of the batch landed, and none overwrote another"
        );
    }

    #[tokio::test]
    async fn country_batch_empty_changes_nothing() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;
        db.set_endpoint_ip_country(EndpointId::new(1), ip("1.1.1.1"), "US")
            .await
            .expect("country");

        db.set_endpoint_ip_countries(&[])
            .await
            .expect("empty batch");

        let resolved = db
            .endpoint_resolutions(&[EndpointId::new(1)])
            .await
            .expect("read");
        assert_eq!(
            resolved
                .get(&EndpointId::new(1))
                .cloned()
                .unwrap_or_default(),
            vec![(ip("1.1.1.1"), Some("US".to_string()))],
        );
    }

    /// The chunked protocol writer stores exactly what the typed single-row
    /// upsert stores — the enum text, the INTEGER flag, the config JSON — and a
    /// re-upsert updates the config while keeping `created_at`. The two paths
    /// must never drift: a wrong spelling here is a protocol that no longer
    /// decodes into its own model.
    #[tokio::test]
    async fn protocols_bulk_matches_the_typed_writer() {
        async fn row_for(conn: &mut toasty::Connection, id: i64) -> toasty_core::stmt::Value {
            let mut rows = toasty::sql::query(format!(
                "SELECT proto_kind, transport_type, security_type, security_sni, \
                 security_fp, security_insecure, config, created_at \
                 FROM protocols WHERE id = {id}"
            ))
            .exec(conn)
            .await
            .expect("read");
            rows.pop().expect("one row")
        }
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");

        let bulk_row = Protocol {
            testability: 2,
            reason_code: None,
            created_at: 0,
            id: ProtocolId::new(1),
            sig: 11,
            proto_kind: ProtocolKind::Vless,
            transport: tcp_transport(),
            security: no_security(),
            config: Deferred::from(crate::codec::Bin(vless_config())),
            links: Deferred::default(),
        };
        // The typed upsert this writer replaced, kept as the reference.
        Protocol::upsert_by_id(ProtocolId::new(2))
            .sig(22)
            .proto_kind(ProtocolKind::Vless)
            .transport(tcp_transport())
            .security(no_security())
            .config(crate::codec::Bin(vless_config()))
            .on_create(|create| {
                create
                    .created_at(now_epoch())
                    .testability(2)
                    .reason_code(None)
            })
            .exec(&mut conn)
            .await
            .expect("typed upsert");

        upsert_protocols_bulk(&mut conn, std::slice::from_ref(&bulk_row))
            .await
            .expect("bulk upsert");

        let bulk = row_for(&mut conn, 1).await;
        let typed = row_for(&mut conn, 2).await;
        assert_eq!(bulk, typed, "bulk and typed rows must be identical");

        // The columns come from the MODEL fields, never from `config`: a row
        // whose Security embed disagrees with its JSON must store the embed's
        // values (the typed writer reads `security.sni`/`insecure`, not
        // `config.security`). This pins that mapping against a future refactor
        // that derives the columns from the config.
        let divergent = Protocol {
            testability: 2,
            reason_code: None,
            created_at: 0,
            id: ProtocolId::new(3),
            sig: 33,
            proto_kind: ProtocolKind::Vless,
            transport: tcp_transport(),
            security: Security {
                r#type: SecurityType::Tls,
                sni: Some("divergent.example".to_string()),
                fp: Some("chrome".to_string()),
                insecure: Some(true),
            },
            // The default fixture's SecurityConfig is empty: no disagreement
            // leaks in from the JSON.
            config: Deferred::from(crate::codec::Bin(vless_config())),
            links: Deferred::default(),
        };
        Protocol::upsert_by_id(ProtocolId::new(4))
            .sig(44)
            .proto_kind(ProtocolKind::Vless)
            .transport(tcp_transport())
            .security(divergent.security.clone())
            .config(crate::codec::Bin(vless_config()))
            .on_create(|create| {
                create
                    .created_at(now_epoch())
                    .testability(2)
                    .reason_code(None)
            })
            .exec(&mut conn)
            .await
            .expect("typed divergent");
        upsert_protocols_bulk(&mut conn, std::slice::from_ref(&divergent))
            .await
            .expect("bulk divergent");
        assert_eq!(
            row_for(&mut conn, 3).await,
            row_for(&mut conn, 4).await,
            "the embeds' columns must match the typed writer even when config disagrees"
        );

        // A re-upsert of the SAME id carries a new config: it must land, while
        // `created_at` (the typed writer's on_create stamp) must not.
        let mut changed = vless_config();
        if let ProtocolConfig::Vless(cfg) = &mut changed {
            cfg.uuid = "11111111-1111-4111-8111-111111111111".to_string().into();
        }
        let mut refreshed = bulk_row.clone();
        refreshed.config = Deferred::from(crate::codec::Bin(changed));
        upsert_protocols_bulk(&mut conn, std::slice::from_ref(&refreshed))
            .await
            .expect("re-upsert");
        let after = row_for(&mut conn, 1).await;
        let created_before = match &typed {
            toasty_core::stmt::Value::Record(r) => r.fields.last().cloned(),
            _ => None,
        };
        let created_after = match &after {
            toasty_core::stmt::Value::Record(r) => r.fields.last().cloned(),
            _ => None,
        };
        assert_eq!(
            created_before, created_after,
            "created_at is on_create only"
        );
        assert_ne!(bulk, after, "the new config must be stored");
    }

    /// Every kind and transport stores the same checked-column labels through
    /// the raw writer as through the typed writer.
    ///
    /// The single VLESS+TCP row above cannot see the label split: `vless` and
    /// `tcp` are spelled identically in the wire dialect and the embed one. 20
    /// of 27 kinds and 2 of 8 transports differ (`ss`/`shadowsocks`,
    /// `hy2`/`hysteria2`, `any-tls`/`any_tls`, `xhttp`/`x_http`, …), and the
    /// column is `CHECK`-constrained to the embed spelling — the wire spelling
    /// fails the whole import chunk (`CHECK constraint failed: proto_kind`).
    #[tokio::test]
    async fn every_protocol_kind_and_transport_bulk_matches_the_typed_writer() {
        async fn labels(conn: &mut toasty::Connection, id: i64) -> toasty_core::stmt::Value {
            let mut rows = toasty::sql::query(format!(
                "SELECT proto_kind, transport_type, security_type \
                 FROM protocols WHERE id = {id}"
            ))
            .exec(conn)
            .await
            .expect("read");
            rows.pop().expect("one row")
        }
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let transports = [
            TransportType::Tcp,
            TransportType::Ws,
            TransportType::Grpc,
            TransportType::Http,
            TransportType::Quic,
            TransportType::Kcp,
            TransportType::HttpUpgrade,
            TransportType::XHttp,
        ];
        let mut id = 100;
        for kind in (1_i32..=27).filter_map(ProtocolKind::try_from_i32) {
            for transport in transports {
                let bulk = Protocol {
                    testability: 2,
                    reason_code: None,
                    created_at: 0,
                    id: ProtocolId::new(id),
                    sig: id,
                    proto_kind: kind,
                    transport: Transport { r#type: transport },
                    security: no_security(),
                    config: Deferred::from(crate::codec::Bin(vless_config())),
                    links: Deferred::default(),
                };
                Protocol::upsert_by_id(ProtocolId::new(id + 1))
                    .sig(id + 1)
                    .proto_kind(kind)
                    .transport(Transport { r#type: transport })
                    .security(no_security())
                    .config(crate::codec::Bin(vless_config()))
                    .on_create(|create| create.created_at(0).testability(2).reason_code(None))
                    .exec(&mut conn)
                    .await
                    .expect("typed upsert");
                upsert_protocols_bulk(&mut conn, std::slice::from_ref(&bulk))
                    .await
                    .expect("bulk upsert");
                assert_eq!(
                    labels(&mut conn, id).await,
                    labels(&mut conn, id + 1).await,
                    "{kind:?} / {transport:?}"
                );
                id += 2;
            }
        }
    }

    /// The import path's bulk literal writer (db-rewamp D10): an IP literal's
    /// row is written once, and a re-import of the SAME literal must NOT erase
    /// the country the geo step stored — `ON CONFLICT DO NOTHING`, not a
    /// re-insert. A duplicated literal in one batch must not raise either.
    #[tokio::test]
    async fn import_literal_bulk_writes_once_and_keeps_the_country() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");

        // v25 foreign key: both address parents must exist.
        for id in [1_i64, 2] {
            toasty::create!(Endpoint {
                created_at: 0,
                id: EndpointId::new(id),
                domain: Endpoint::derive_domain(&format!("host{id}.example"), HostType::Dns).0,
                sub_domain: Endpoint::derive_domain(&format!("host{id}.example"), HostType::Dns).1,
                port: 443,
                ports: Vec::<u16>::new(),
            })
            .exec(&mut conn)
            .await
            .expect("endpoint");
        }

        crate::endpoint_ip::insert_literals_bulk(
            &mut conn,
            &[
                (EndpointId::new(1), ip("198.51.100.7")),
                (EndpointId::new(1), ip("198.51.100.7")), // duplicate in-batch
                (EndpointId::new(2), ip("2001:db8::1")),
            ],
        )
        .await
        .expect("bulk literals");
        db.set_endpoint_ip_country(EndpointId::new(1), ip("198.51.100.7"), "FR")
            .await
            .expect("country");

        // A second import of the same literal keeps the row and its country.
        crate::endpoint_ip::insert_literals_bulk(
            &mut conn,
            &[(EndpointId::new(1), ip("198.51.100.7"))],
        )
        .await
        .expect("re-import");
        assert_eq!(
            db.endpoint_resolutions(&[EndpointId::new(1)])
                .await
                .expect("read")
                .get(&EndpointId::new(1))
                .cloned()
                .unwrap_or_default(),
            vec![(ip("198.51.100.7"), Some("FR".to_string()))],
            "one row, country intact, no duplicate",
        );
    }

    #[tokio::test]
    async fn country_batch_creates_missing_address_rows() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "dns.example", HostType::Dns, 443, 10).await;

        // The geo step can finish before the resolution event's write lands
        // (they are separate tasks): a country in the batch must create its
        // row, and the later resolution write must keep it.
        db.set_endpoint_ip_countries(&[
            (EndpointId::new(1), ip("9.9.9.9"), "DE".to_string()),
            (EndpointId::new(1), ip("1.1.1.1"), "US".to_string()),
        ])
        .await
        .expect("batch first");
        db.update_endpoint_resolution(
            EndpointId::new(1),
            vec![ip("9.9.9.9"), ip("1.1.1.1")],
            ts(100),
        )
        .await
        .expect("resolve second");

        let resolved = db
            .endpoint_resolutions(&[EndpointId::new(1)])
            .await
            .expect("read");
        assert_eq!(
            resolved
                .get(&EndpointId::new(1))
                .cloned()
                .unwrap_or_default(),
            vec![
                (ip("1.1.1.1"), Some("US".to_string())),
                (ip("9.9.9.9"), Some("DE".to_string())),
            ],
        );
    }

    #[tokio::test]
    async fn set_manual_override_sets_and_clears() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "10.10.10.10", HostType::Ipv4, 53, 10).await;
        seed_link(&mut conn, 1, 1002, 20).await;

        db.set_manual_override(EndpointId::new(1), Some(ProtocolId::new(1001)))
            .await
            .expect("set");
        let ep = Endpoint::filter_by_id(EndpointId::new(1))
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(ep.manual_protocol_override, Some(ProtocolId::new(1001)));

        db.set_manual_override(EndpointId::new(1), None)
            .await
            .expect("clear");
        let ep = Endpoint::filter_by_id(EndpointId::new(1))
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(ep.manual_protocol_override, None);
    }

    #[tokio::test]
    async fn restore_endpoint_bumps_last_seen() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "1.2.3.4", HostType::Ipv4, 443, 10).await;
        seed_link(&mut conn, 1, 1002, 20).await;

        db.restore_endpoint(EndpointId::new(1))
            .await
            .expect("restore");

        let now = crate::models_toasty::now_epoch();
        let links: Vec<ProfileStats> =
            ProfileStats::filter(ProfileStats::fields().endpoint_id().eq(EndpointId::new(1)))
                .exec(&mut conn)
                .await
                .expect("links");
        assert_eq!(links.len(), 2);
        for link in links {
            assert!(
                link.last_seen_at >= now - 60,
                "every link of the endpoint is refreshed"
            );
        }
    }

    #[tokio::test]
    async fn upsert_group_replaces_row() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        let mut g = Group {
            id: "g1".to_string(),
            name: Some("A".to_string()),
            url: Some("https://example.com/sub".to_string()),
            enabled: true,
            user_agent: None,
            convert_target: None,
            sort_order: Some(0),
            last_refreshed: None,
            status: None,
            error_message: None,
            refresh_interval: Some(30),
        };
        db.upsert_group(&g).await.expect("insert");

        g.name = Some("B".to_string());
        g.enabled = false;
        db.upsert_group(&g).await.expect("update");

        let rows: Vec<Group> = Group::filter(Group::fields().id().eq("g1".to_string()))
            .exec(&mut conn)
            .await
            .expect("rows");
        assert_eq!(rows.len(), 1, "upsert replaces insert_group/update_group");
        let stored = Group::filter_by_id("g1".to_string())
            .first()
            .exec(&mut conn)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(stored.name.as_deref(), Some("B"));
        assert!(!stored.enabled);
    }

    #[tokio::test]
    async fn clear_group_endpoints_and_delete_group() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        seed_endpoint(&mut conn, 1, 1001, "1.2.3.4", HostType::Ipv4, 443, 10).await;
        toasty::create!(EndpointGroup {
            endpoint_id: EndpointId::new(1),
            group_id: "g-a".to_string(),
            last_seen_at: ts(1),
        })
        .exec(&mut conn)
        .await
        .expect("link a");
        toasty::create!(EndpointGroup {
            endpoint_id: EndpointId::new(1),
            group_id: "g-b".to_string(),
            last_seen_at: ts(1),
        })
        .exec(&mut conn)
        .await
        .expect("link b");

        let n = db.clear_group_endpoints("g-a").await.expect("clear");
        assert_eq!(n, 1, "clear_group returns the link count");
        let remaining: Vec<EndpointGroup> =
            EndpointGroup::all().exec(&mut conn).await.expect("rows");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].group_id, "g-b");

        // delete_group removes the remaining links + the group, keeps endpoints.
        db.upsert_group(&Group {
            id: "g-b".to_string(),
            name: None,
            url: None,
            enabled: true,
            user_agent: None,
            convert_target: None,
            sort_order: None,
            last_refreshed: None,
            status: None,
            error_message: None,
            refresh_interval: None,
        })
        .await
        .expect("group b");
        db.delete_group("g-b").await.expect("delete group");

        let count = EndpointGroup::all()
            .count()
            .exec(&mut conn)
            .await
            .expect("count");
        assert_eq!(count, 0, "group links deleted");
        assert!(
            Group::filter_by_id("g-b".to_string())
                .first()
                .exec(&mut conn)
                .await
                .expect("read")
                .is_none(),
            "group deleted"
        );
        assert!(
            Endpoint::filter_by_id(EndpointId::new(1))
                .first()
                .exec(&mut conn)
                .await
                .expect("read")
                .is_some(),
            "endpoint + links survive group deletion"
        );
    }

    /// Aggregating a group's addresses into ONE blob, and decoding it without
    /// hex parsing. Measured 2026-09-16, and **not** adopted for the page:
    /// `docs/aegis/specs/2026-09-16-db-claim-verification.md` §2 row 6c.
    ///
    /// The idea (this test): `unhex(string_agg(hex(x), ''))` concatenates every
    /// address of a group into a single BLOB, and the decoder slices it by a
    /// fixed width — no comma split, no per-token hex parse, where the shipped
    /// carrier is `group_concat(hex(ip_key), ',')` and decodes token by token.
    ///
    /// What the measurement says (200-endpoint resolved page, 277 addresses,
    /// 7,656-endpoint feed, release build):
    ///
    /// * **The SQL side is not gated** — `string_agg`, `hex`, `unhex` and
    ///   `FILTER` all work with the custom-types flag OFF (the flag this test
    ///   passes is only what makes the `STRICT` DDL below legal; see the note in
    ///   `docs/database-manual-sql.md`).
    /// * **Equal in cost, identical in output**: statement 747–836 µs shipped
    ///   against 758–776 µs as one blob (the spread is run-to-run noise), decode
    ///   4.7 µs against 4.6–7.4 µs, and the decoded address sets are EQUAL
    ///   (277 == 277). Parsing the shipped text form for a whole page costs
    ///   8–14 µs, which is ≤0.4 % of a page.
    /// * **The split variant is wrong, not just slower**: on a `(family, addr)`
    ///   table the same `chunks::<4>()` decode returned **367** addresses where
    ///   the packed key has 277 — a single concatenated blob cannot be sliced by
    ///   one width when IPv4 and IPv6 are mixed, so it silently invents
    ///   addresses. Two `FILTER`ed aggregates would be needed to fix that.
    ///
    /// So the shipped `group_concat(hex(ip_key))` stays: same result, same cost,
    /// one authoritative spelling (the packed key's byte order IS address
    /// order), and no mixed-family trap. If the blob form is ever adopted, the
    /// correct decoder is a WALK over the packed key — the same bytes, family
    /// byte then 4/16 octets — which is byte-identical to the shipped output and
    /// needs no schema change.
    #[tokio::test]
    async fn test_array_agg_result_deserialize_to_ips() {
        use toasty::stmt::Value;

        #[derive(Debug, PartialEq)]
        struct TestIPs {
            epid: i64,
            ipv4: Box<[std::net::Ipv4Addr]>,
            ipv6: Box<[std::net::Ipv6Addr]>,
        }

        fn blob_to_ipv4(full_blob: &[u8]) -> Option<Box<[std::net::Ipv4Addr]>> {
            let (ipv4_blobs, &[]) = full_blob.as_chunks::<4>() else {
                return None;
            };
            Some(
                ipv4_blobs
                    .iter()
                    .copied()
                    .map(std::net::Ipv4Addr::from_octets)
                    .collect(),
            )
        }
        fn blob_to_ipv6(full_blob: &[u8]) -> Option<Box<[std::net::Ipv6Addr]>> {
            let (ipv4_blobs, &[]) = full_blob.as_chunks::<16>() else {
                return None;
            };
            Some(
                ipv4_blobs
                    .iter()
                    .copied()
                    .map(std::net::Ipv6Addr::from_octets)
                    .collect(),
            )
        }

        let db = Database::in_memory().await.expect("should open");
        // let db = toasty::Db::builder()
        //     .build(crate::driver::Turso::in_memory().experimental_custom_types(true))
        //     .await
        //     .expect("should open");
        let mut conn = db.connection().await.expect("should connect");

        toasty::sql::statement(
            "CREATE TABLE IF NOT EXISTS test_ips (epid INTEGER, ipv4 BLOB, ipv6 BLOB);",
        )
        .exec(&mut conn)
        .await
        .expect("should create");

        toasty::sql::statement("INSERT INTO test_ips VALUES (?, ?, ?), (?, ?, ?);")
            .bind(1_i32)
            .bind((0_u8..4).collect::<Vec<_>>())
            .bind((0_u8..16).collect::<Vec<_>>())
            .bind(1_i32)
            .bind((8_u8..12).collect::<Vec<_>>())
            .bind((16_u8..32).collect::<Vec<_>>())
            .exec(&mut conn)
            .await
            .expect("should insert");

        let mut rows = toasty::sql::query(
            "select epid, unhex(string_agg(hex(ipv4), '')) as ipv4, unhex(string_agg(hex(ipv6), '')) as ipv6 from test_ips group by epid",
        )
        .exec(&mut conn)
        .await
        .expect("should select")
        .into_iter()
        .map(Value::into_record);

        let test_ips = {
            let row = rows.next().expect("at least one row");
            let [Value::I64(epid), Value::Bytes(ipv4), Value::Bytes(ipv6)] = row.as_ref() else {
                panic!("expected three columns (bigint, blob, blob), found: {row:#?}");
            };
            TestIPs {
                epid: *epid,
                ipv4: blob_to_ipv4(ipv4).expect("valid blob"),
                ipv6: blob_to_ipv6(ipv6).expect("valid blob"),
            }
        };
        assert_eq!(
            test_ips,
            TestIPs {
                epid: 1,
                ipv4: Box::from(&[
                    std::net::Ipv4Addr::from_octets([0, 1, 2, 3]),
                    std::net::Ipv4Addr::from_octets([8, 9, 10, 11])
                ] as &[_]),
                ipv6: Box::from(&[
                    std::net::Ipv6Addr::from_octets([
                        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
                    ]),
                    std::net::Ipv6Addr::from_octets([
                        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
                    ])
                ] as &[_])
            }
        );
        assert!(rows.next().is_none());
    }

    /// The keyset walk must return exactly the single-statement set: an
    /// off-by-one in the page boundary would silently skip an endpoint every
    /// 10 000 rows, and the sweep is the only thing that reclaims it.
    #[tokio::test]
    async fn the_sweep_pages_to_the_same_candidate_set() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        for id in 1..=5 {
            db.upsert_endpoint(&endpoint_struct(id, "1.2.3.4", HostType::Ipv4, 443))
                .await
                .expect("endpoint");
        }
        db.upsert_protocol(&protocol_struct(1001))
            .await
            .expect("protocol");
        // Endpoint 3 is fresh; the other four are stale at the cutoff.
        db.upsert_link(&link_struct(1001, 3, 100))
            .await
            .expect("link");

        let cutoff = 50;
        let paged = Database::never_observed_candidates_paged(&mut conn, cutoff, 2)
            .await
            .expect("paged");
        let whole = Database::never_observed_candidates_paged(&mut conn, cutoff, 1000)
            .await
            .expect("whole");

        assert_eq!(paged, whole, "the page size must not change the set");
        assert_eq!(
            paged.iter().map(|id| id.get()).collect::<Vec<_>>(),
            vec![1, 2, 4, 5]
        );
    }

    /// Issue 042: the WRITE is paged too. Five candidates at a page of two must
    /// be deleted in three page transactions, all of them — a single
    /// all-at-once transaction (the shape the scan's paging replaced) reports
    /// one.
    #[tokio::test]
    async fn a_purge_deletes_each_page_in_its_own_transaction() {
        let db = Database::in_memory().await.expect("in-memory db");
        let mut conn = db.connection().await.expect("connection");
        for id in 1..=5i64 {
            seed_endpoint(
                &mut conn,
                id,
                1000 + id,
                "stale.example",
                HostType::Dns,
                443,
                10,
            )
            .await;
        }

        let (deleted, transactions) = db.purge_expired_pages(50, 2).await.expect("paged purge");
        assert_eq!(deleted, 5, "every candidate is purged");
        assert_eq!(
            transactions, 3,
            "five candidates at a page of two are three transactions"
        );
        let rows = toasty::sql::query("SELECT COUNT(*) FROM endpoints")
            .exec(&mut conn)
            .await
            .expect("count");
        let remaining = rows.iter().find_map(|row| match row {
            toasty_core::stmt::Value::Record(record) => record.fields.first().cloned(),
            _ => None,
        });
        assert!(
            matches!(remaining, Some(toasty_core::stmt::Value::I64(0))),
            "no candidate survives the paging"
        );
    }

    /// Issue 096: 1000 flipped rows across three verdict buckets prepare one
    /// statement per bucket, not one per row.
    #[test]
    fn verdict_updates_are_bucketed_and_chunked() {
        let mut updates: Vec<(ProtocolId, u8, Option<u16>)> = Vec::with_capacity(1000);
        for i in 0..1000i64 {
            let (testability, reason) = match i % 3 {
                0 => (0u8, None),
                1 => (1u8, Some(10u16)),
                _ => (1u8, Some(11u16)),
            };
            updates.push((ProtocolId::new(i + 1), testability, reason));
        }
        let groups = verdict_update_groups(&updates);
        assert_eq!(groups.len(), 3, "one group per distinct stored pair");
        assert_eq!(
            groups.iter().map(|(_, _, ids)| ids.len()).sum::<usize>(),
            1000,
            "every id lands in exactly one bucket"
        );
        let statements: usize = groups
            .iter()
            .map(|(_, _, ids)| ids.len().div_ceil(400))
            .sum();
        assert!(
            statements <= 3,
            "1000 rows in 3 buckets are at most 3 statements, got {statements}"
        );
    }

    /// The bucketed form still writes every row: one IN-list per verdict.
    #[tokio::test]
    async fn bucketed_verdict_writes_reach_every_protocol_row() {
        let db = Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("connection");
        for id in 1..=5i64 {
            toasty::sql::query(format!(
                "INSERT INTO protocols (id, sig, proto_kind, transport_type, security_type, \
                 config, created_at, testability, reason_code) \
                 VALUES ({id}, {id}, '{}', 'tcp', 'none', x'00', 0, 2, NULL)",
                ProtocolKind::Vless.as_db_label()
            ))
            .exec(&mut conn)
            .await
            .expect("protocol");
        }
        drop(conn);
        let updates = vec![
            (ProtocolId::new(1), 0u8, None),
            (ProtocolId::new(2), 0u8, None),
            (ProtocolId::new(3), 1u8, Some(10u16)),
            (ProtocolId::new(4), 1u8, Some(11u16)),
            (ProtocolId::new(5), 1u8, Some(10u16)),
        ];
        db.set_protocol_testability(&updates)
            .await
            .expect("verdicts");
        let mut conn = db.connection().await.expect("connection");
        let rows =
            toasty::sql::query("SELECT id, testability, reason_code FROM protocols ORDER BY id")
                .exec(&mut conn)
                .await
                .expect("read back");
        let got: Vec<(i64, i64, Option<i64>)> = rows
            .iter()
            .map(|row| match row {
                toasty_core::stmt::Value::Record(record) => (
                    match record.fields.first() {
                        Some(toasty_core::stmt::Value::I64(n)) => *n,
                        _ => panic!("id"),
                    },
                    match record.fields.get(1) {
                        Some(toasty_core::stmt::Value::I64(n)) => *n,
                        _ => panic!("testability"),
                    },
                    match record.fields.get(2) {
                        Some(toasty_core::stmt::Value::I64(n)) => Some(*n),
                        _ => None,
                    },
                ),
                _ => panic!("row"),
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (1, 0, None),
                (2, 0, None),
                (3, 1, Some(10)),
                (4, 1, Some(11)),
                (5, 1, Some(10)),
            ],
            "every row carries its bucket's verdict"
        );
    }
}
