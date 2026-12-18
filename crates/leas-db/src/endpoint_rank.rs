//! Materialized per-endpoint ordering keys.
//!
//! The Profiles page used to derive each endpoint's position from a
//! `ROW_NUMBER() OVER (PARTITION BY endpoint_id …)` window over every link
//! plus correlated subqueries for the display-link sorts. On the reference
//! feed (7,672 endpoints / 9,048 links) that cost ~975 ms per page fetch: the
//! window re-evaluates the ordering law for the whole table on every page.
//! Storing the keys and reading them through an index makes the same page
//! ~1 ms (measured; the plan is `SCAN … USING COVERING INDEX`).
//!
//! The keys are DERIVED STATE of the decision-16 law. The law is implemented
//! ONCE, here, over a minimal [`RankLink`] view — `EndpointRow::link_test_key`
//! delegates to it, so the panel order, the stored keys, and the parity golden
//! cannot drift apart. SQL only stores the numbers and reads them back; it
//! never re-derives the law.

use std::collections::HashMap;

use toasty_core::driver::operation::TransactionMode;
use toasty_core::stmt::Value;

use crate::models_toasty::{
    Endpoint, EndpointId, EndpointRank, EndpointRow, ProfileErr, ProfileStats, Protocol, ProtocolId,
};
use leas_proto::proto_spec::{
    SecurityType, TransportType,
    weight::{ConfigWeight, ZERO_WEIGHT, weight_of},
};

/// Sentinel for "no display link": sorts before any real timestamp, matching
/// the retired SQL `COALESCE(<seen>, '')` (empty text sorts first ascending).
pub const NO_SEEN: i64 = i64::MIN;
/// Process-wide Active-view TTL (seconds). `band` is materialized against
/// `now − this` at write and sweep time, so the DB layer needs the same ttl
/// the page uses. Set once at startup (and on settings save) from the config;
/// defaults to 7 days so a write before the setter runs is still sensible.
static ACTIVE_TTL_SECS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(7 * 86400);

/// Set the Active-view TTL used to materialize `band` (startup + settings save).
pub(crate) fn active_cutoff() -> i64 {
    crate::models_toasty::now_epoch() - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_active_ttl_secs(secs: i64) {
    ACTIVE_TTL_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
}

/// The link facts the ordering law reads. Built from a typed `ProfileStats`
/// when one is in hand, or straight from the stored columns when the refresh
/// path would otherwise pay ~0.8 ms per bound id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankLink {
    pub protocol_id: i64,
    /// `Some(real)` / `Some(fast)` for a measured link (the flag is "is it a
    /// real ping"), `None` when the link carries no latency.
    pub measured: Option<bool>,
    pub delay: i32,
    pub error_kind: Option<ProfileErr>,
    /// Epoch seconds of the link's `last_seen_at` (the recency tiebreak).
    pub seen_secs: i64,
    /// Epoch seconds of the last successful connect (the claim clock).
    pub last_used_secs: Option<i64>,
    pub speed: Option<i64>,
    pub traffic: i64,
    /// The link carries a purge verdict (spec `2026-09-17-purge-reason`). It can
    /// no longer represent the endpoint while a live link exists.
    pub purged: bool,
    /// The link's stability bin, `0` (best) `..=7` (worst) — its recent
    /// real-probe success rate, coarsened (spec `2026-10-09-stab-bin-design`).
    /// Derived from the ring at construction, never stored on [`RankLink`] as a
    /// mask: nothing above the law needs the raw bits.
    pub stab: u8,
    /// The link's ring holds at least one success — the input to the endpoint
    /// `proven` OR. Not part of the key: reliability orders, it does not
    /// represent.
    pub proven: bool,
    /// Whether the link's NEWEST ring sample succeeded (`None`: never
    /// sampled). The live-first representative/display predicate (spec
    /// `2026-10-20-stab-alive-design` D3/D4), derived once at construction so
    /// the panel order, the stored keys, and the display link cannot drift.
    pub latest_ok: Option<bool>,
    /// The static config weight — the compiled "which stack is likelier to
    /// work" prior (spec `2026-10-01-static-config-weight-design`).
    ///
    /// A FIELD, not something a `ProfileStats` conversion can derive: that row
    /// carries no protocol. Every construction site resolves it and passes it
    /// to [`RankLink::new`]; there is deliberately no weight-less constructor.
    pub weight: ConfigWeight,
}

/// The weight as the packed `u64` the law compares and the DB stores.
///
/// Big-endian packing puts the dominant `security` band in the most significant
/// bytes, so this number and the memcmp order of the stored BLOB are the same
/// order by construction.
#[must_use]
pub const fn weight_u64(weight: ConfigWeight) -> u64 {
    u64::from_be_bytes(weight.to_be_bytes())
}

/// The representative-LINK key tuple: `(bin, stab, !weight, -seen, protocol_id)`.
pub type LinkKey = leas_linkstate::RankKey;

/// The ONE statement of the live-first representative rule (spec
/// `2026-10-20-stab-alive-design` D3).
///
/// The rule: the min-key link among links whose NEWEST ring sample succeeded
/// and that carry no purge verdict; when no link is live, the plain min-key
/// link. Every representative choice — the stored rank keys and the typed
/// in-memory panel — reads this, so the panel order, the stored keys, and the
/// parity golden cannot drift apart.
///
/// Returns the chosen link's index and its key.
#[must_use]
pub fn representative_index(links: &[RankLink], dns_unresolved: bool) -> Option<(usize, LinkKey)> {
    leas_linkstate::rank::representative(
        links
            .iter()
            .enumerate()
            .map(|(index, link)| (index, link.is_live(), link.key(dns_unresolved))),
    )
}

impl RankLink {
    /// The live-first predicate: the newest ring sample succeeded and no purge
    /// verdict. It selects the representative.
    #[must_use]
    pub fn is_live(&self) -> bool {
        !self.purged && self.latest_ok == Some(true)
    }

    /// The `State::Alive` predicate the band stores: live AND no failure
    /// marker. A positive-evidence failure (the origin answered with an error
    /// status) is persisted but never samples the ring, so the ring alone keeps
    /// reporting the earlier success — a fully failing endpoint would stay in
    /// the Alive band and sort between working servers while its Real cell says
    /// `[real]`.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.is_live() && self.error_kind.is_none()
    }

    /// Build a link view. The weight is REQUIRED, not defaulted: it comes from
    /// the link's protocol, which this row does not carry.
    #[must_use]
    pub fn new(link: &ProfileStats, weight: ConfigWeight) -> Self {
        // A row's provenance is carried by WHICH delay column is populated
        // (schema 19): a real delay outranks a fast one of any delay, so the
        // real one is read first and the fast one only when there is no real
        // measurement.
        let (measured, delay) = match (link.latency.real_delay, link.latency.fast_delay) {
            (Some(delay), _) => (Some(true), delay),
            (None, Some(delay)) => (Some(false), delay),
            (None, None) => (None, i32::MAX),
        };
        let (mask, len) = (
            link.stab_mask.cast_unsigned(),
            u8::try_from(link.stab_len.clamp(0, i64::from(STAB_WINDOW))).unwrap_or(0),
        );
        Self {
            protocol_id: link.protocol_id.get(),
            measured,
            delay,
            error_kind: link.error.as_ref().map(|e| e.kind),
            seen_secs: link.last_seen_at,
            last_used_secs: link.last_used_at,
            speed: link.speed_bps,
            traffic: link
                .traffic
                .total_up
                .saturating_add(link.traffic.total_down),
            purged: link.purge_reason.is_some(),
            // A negative or oversized stored len is a corrupt row: clamp rather
            // than shift by >63 (which is UB-ish in debug) or index a bogus bin.
            stab: stab_bin(mask, len),
            proven: stab_proven(mask, len),
            latest_ok: stab_latest_ok(mask, len),
            weight,
        }
    }

    /// Ascending key `(bin, stab, !weight, -seen, protocol_id)` — the
    /// representative-LINK key (db-rewamp D11 + stab-bin spec +
    /// `2026-10-20-stab-alive-design` D2/D3). The bin buckets delay AND error
    /// class (see [`Self::bin`]); the weight is NEGATED (`u64::MAX -`) so this
    /// stays ONE plain ascending tuple consumed by a single `.min()`, exactly
    /// like the negated recency below: a `Reverse` or any non-tuple wrapper
    /// would fork the single-implementation property the panel order and the
    /// stored keys both depend on. Higher weight = better, and — deliberately,
    /// at the accepted cost of the feature — it outranks the raw delay inside
    /// a bin, so a 900 ms REALITY link sorts above a 40 ms TCP one.
    ///
    /// The purged bin (16) sits below every live band, so an endpoint's
    /// representative key is a live link whenever one exists; an endpoint
    /// whose links are all purged still gets a deterministic position for the
    /// Purgatory/All views.
    #[must_use]
    pub const fn key(&self, dns_unresolved: bool) -> (u8, u8, u64, i64, i64) {
        leas_linkstate::rank::link_rank_key(
            self.bin(dns_unresolved),
            self.stab,
            weight_u64(self.weight),
            self.seen_secs,
            self.protocol_id,
        )
    }

    /// The delay bin (db-rewamp D11 + spec `2026-10-20-stab-alive-design`
    /// D2): real<50..real≥1000 = 0-5, fast<50..fast≥1000 = 6-11, untested =
    /// 12, dns-err = 15, purged = 16. A real measurement stays above a fast
    /// one of any delay.
    ///
    /// An error no longer dominates a known-good delay: a real/name error
    /// keeps the link's STORED latency bin while the link's ring holds a real
    /// success (`proven`) — the recent failure demotes through the stab bin —
    /// and falls to 13 only when the ring has no success at all (never
    /// succeeded, or the window died). The fast-error arm is UNCHANGED: a
    /// fast failure never samples the ring, so the stab demotion cannot
    /// express it.
    ///
    /// **A MEASURED link is never in the DNS band (15).** The band says "this
    /// name does not resolve", but a measurement is the transport coming up —
    /// and the probe dials the NAME and lets the OS resolve it, WITHOUT
    /// persisting the resolution. So a DNS endpoint the probe reached has an
    /// empty address set AND a measurement: the two facts are both true, and
    /// the band must not file it as unresolved. Before this, such a row sat in
    /// band 15 — BELOW every real-error band (13) — so a working server
    /// sorted below the failures, which is the ordering law inverted.
    ///
    /// The band still applies to a link with NO measurement: that is the
    /// genuinely unresolved case (the probe never reached it, or never ran).
    #[must_use]
    pub const fn bin(&self, dns_unresolved: bool) -> u8 {
        let measurement = match self.measured {
            Some(true) => Some(leas_linkstate::MeasurementKind::Real),
            Some(false) => Some(leas_linkstate::MeasurementKind::Fast),
            None => None,
        };
        let failure = match self.error_kind {
            Some(ProfileErr::Real) => Some(leas_linkstate::FailureKind::Real),
            Some(ProfileErr::Fast) => Some(leas_linkstate::FailureKind::Fast),
            Some(ProfileErr::Name) => Some(leas_linkstate::FailureKind::Name),
            None => None,
        };
        leas_linkstate::projection::evidence_class_bin(
            self.purged,
            dns_unresolved,
            measurement,
            self.delay,
            failure,
            self.proven,
        )
    }
}

// ── Stability ring (spec `2026-10-09-stab-bin-design`) ──────────────────
//
// A link's recent real-probe outcomes, packed as a ring of the last
// `STAB_WINDOW` samples: bit `i` is the `i`-th OLDEST live sample, `1` = the
// probe succeeded. Only real-level evidence appends (a real probe that ran, or
// — in a real-capable batch — the hard-fast failure that retired it); a fast
// success never does, and a fast-ONLY batch never does.
//
// The ring rather than two counters because a counter cannot evict ONE
// outcome: a tumbling reset throws the whole window away at once and makes
// `stab_bin` sawtooth. `bits [len, 64)` are always zero, so `count_ones()` is
// the success count at every length.

/// The stability derivation's own version.
///
/// An edit to the `stab_bin` thresholds (or to
/// `STAB_WINDOW`/`STAB_WARMUP`/`STAB_NEUTRAL`) invalidates every STORED
/// `rank_stab` exactly as a weight-cell edit invalidates every stored
/// `rank_weight`. Bump on any such change.
///
/// v2 (spec `2026-10-20-stab-alive-design`): the bin law reads the stored
/// latency through a real error (last-good-delay bin) and the representative
/// is live-first — every stored `rank_bin`/`rank_stab` pair must re-derive.
///
/// v3 (2026-10-22): a MEASURED link is never in the DNS band (15). The
/// probe dials the DNS name and the OS resolves it, WITHOUT persisting the
/// resolution — so a DNS endpoint the probe reached has an empty address set
/// AND a measurement, and the old law filed it below every real-error band.
/// A working server sorted below the failures: the ordering law inverted.
/// Every stored `rank_bin` must re-derive.
///
/// v4 (2026-11-06): `band` now has three values — 0 `Alive` (fresh and the
/// representative is live: newest real probe succeeded and no failure marker,
/// the `State::Alive` predicate), 1 `Active` (fresh, not alive), 2
/// `Purgatory` (stale). The stored `rank_alive` column is written by the same
/// recompute, so every existing rank row must be refreshed once.
/// v5 (2026-12-07): the claim is the D10 maximum over group membership,
/// `last_used`, every link (purged included) and the success stamp. Every
/// stored `rank_newest_seen`/band pair must re-derive.
pub const STAB_VERSION: u32 = 5;

/// The version of every INPUT to the stored rank keys — the compiled weight
/// tables *and* the stability thresholds. The stamp in `rank_weight_meta` holds
/// this one number, so a mismatch rebuilds both `rank_weight` and
/// `rank_stab`/`rank_proven` in a single pass; a second meta table would be a
/// second staleness path for one fact (spec `2026-10-09-stab-bin-design` §6.4).
///
/// The folded form changes whenever either input does, and an existing
/// database's stored `WEIGHT_VERSION`-only value never equals it, so the first
/// open after this feature ships recomputes once — which is what the new
/// `rank_stab`/`rank_proven` columns need anyway.
// `as` (not `From`) because a `const` cannot call a `From` impl on this
// toolchain; both casts are lossless by construction (`u32` -> `i64`).
//
// The `+ N` is the RANK-LAW version: it moved from 1 to 2 when `rank_addr`
// became ONE derivation (DNS host → empty, IP host → `min(ip_key)`, issue 124),
// and to 3 when `rank_alive` began requiring no failure marker (it now matches
// `State::Alive`), so every existing database re-heals its stored keys and
// bands on the next open.
#[allow(clippy::cast_lossless)]
const KEY_INPUTS_VERSION: i64 =
    (crate::weight::WEIGHT_VERSION as i64) * 100 + (STAB_VERSION as i64) + 3;

/// Version of the derived `link_state` law. Independent of the rank-key
/// inputs; a mismatch rebuilds states only (through the same refresh).
const LINK_STATE_VERSION: i64 = 4;

/// The running code's key-input version, for tests that assert what an open
/// stamps into `rank_weight_meta`.
#[must_use]
pub const fn key_inputs_version() -> i64 {
    KEY_INPUTS_VERSION
}

pub use leas_linkstate::facts::{STAB_NEUTRAL, STAB_WARMUP, STAB_WINDOW};

/// Append one outcome to the ring, returning the new `(mask, len)`.
#[must_use]
pub const fn append_sample(mask: u64, len: u8, ok: bool) -> (u64, u8) {
    let ring = leas_linkstate::Ring::from_raw(mask, len).append(ok);
    (ring.mask(), ring.len())
}

/// Successes in the live window.
#[must_use]
pub const fn stab_successes(mask: u64, len: u8) -> u32 {
    leas_linkstate::Ring::from_raw(mask, len).successes()
}

/// The stability bin, `0` (best) `..=7` (worst).
#[must_use]
pub const fn stab_bin(mask: u64, len: u8) -> u8 {
    leas_linkstate::Ring::from_raw(mask, len).stab_bin()
}

/// Whether the link's window holds at least one success.
#[must_use]
pub const fn stab_proven(mask: u64, len: u8) -> bool {
    leas_linkstate::Ring::from_raw(mask, len).proven()
}

/// Whether the NEWEST sample in the window succeeded.
#[must_use]
pub const fn stab_latest_ok(mask: u64, len: u8) -> Option<bool> {
    leas_linkstate::Ring::from_raw(mask, len).latest_ok()
}

/// Consecutive successful samples at the newest end of the ring.
#[must_use]
pub const fn stab_streak(mask: u64, len: u8) -> u8 {
    leas_linkstate::Ring::from_raw(mask, len).streak()
}

/// The ONE derivation of the stored `rank_addr` tiebreak/search key (issue
/// 124).
///
/// A DNS host's name is searched through `rank_domain`/`rank_sub_domain`, so
/// its address key is EMPTY even when the resolver stored addresses for it.
/// An IP host's key is the SMALLEST packed address, so the value does not
/// depend on which `endpoint_ip` row the planner happened to return first.
/// Every writer (incremental refresh, open-time heal, typed derivation) calls
/// this helper; a second spelling of the rule is the defect.
fn rank_addr(domain: &str, min_key: Option<&[u8]>) -> Vec<u8> {
    if domain.is_empty() {
        min_key.map_or_else(Vec::new, <[u8]>::to_vec)
    } else {
        Vec::new()
    }
}

/// The endpoint's own `rank_addr` key, from its typed address set.
fn endpoint_addr_key(row: &EndpointRow) -> Vec<u8> {
    let min_key = row
        .resolved_ips
        .iter()
        .map(|ip| crate::endpoint_ip::key_of(*ip))
        .min();
    rank_addr(&row.endpoint.domain, min_key.as_deref())
}

/// True when the endpoint is a DNS host whose resolution has not landed.
///
/// The second input is "does it have any resolved address", which the
/// `endpoint_ip` table answers (`EndpointRow::resolved_ips`). A failed lookup
/// is not a different state: it stamps `resolved_at` and leaves the address
/// set empty, which is exactly the unresolved band this flag is for.
///
/// **The flag alone does NOT sink a link (2026-10-22).** The probe dials the
/// DNS NAME and lets the OS resolve it, WITHOUT persisting the resolution — so
/// a DNS endpoint the probe reached has an EMPTY address set AND a
/// measurement. The bin law therefore needs POSITIVE evidence of
/// "unresolved": a MEASURED link keeps its measurement's band, and this flag
/// only sinks the links that were never measured. Before that, a working
/// server sorted below the failures (the band is the first term of the
/// ordering key, and the DNS band sits below every real-error band).
#[must_use]
pub const fn dns_unresolved_endpoint(domain: &str, has_address: bool) -> bool {
    !domain.is_empty() && !has_address
}

/// True for an [`EndpointRow`].
#[must_use]
pub const fn dns_unresolved(row: &EndpointRow) -> bool {
    row.endpoint.is_dns() && row.resolved_ips.is_empty()
}

/// A rank row plus the one key that is NOT a model field.
///
/// `rank_weight` is a RAW column (added with `ALTER TABLE ADD COLUMN` beside
/// `band`), and the toasty model has no seat for a raw column —
/// declaring it on `EndpointRank` instead would need schema tag 15, which
/// decision 4 defines as a full database wipe. So the write path carries this
/// plain row instead of the model.
#[derive(Debug, Clone)]
pub struct RankRow {
    pub rank: EndpointRank,
    /// The REPRESENTATIVE link's weight — the one the law picked, so the stored
    /// key and the stored weight always describe the same link.
    pub weight: ConfigWeight,
    /// The endpoint's newest real probe succeeded (the `Alive` band's fact).
    /// A raw column beside `band`, because the reband sweep must be able to
    /// recompute a row's band from stored integers alone.
    pub alive: bool,
}

/// The weight of a protocol row.
///
/// From the discriminators it already stores in scalar columns
/// (`transport.type`, `security.type`/`sni`/`fp`). The deferred `config` JSON
/// is NOT read: nothing in the formula needs it.
#[must_use]
pub fn weight_of_protocol(protocol: &Protocol) -> ConfigWeight {
    weight_of(
        protocol.transport.r#type,
        protocol.security.r#type,
        protocol.security.sni.as_deref(),
        protocol.security.fp.as_deref(),
    )
}

/// The weight for one link read from the raw `protocols` columns.
///
/// A NULL (the LEFT JOIN missed) or an unrecognised spelling is
/// [`ZERO_WEIGHT`] — "worst", never a guess, so a schema drift surfaces as a
/// worst-case weight instead of a panic on the write path.
///
/// The transport column is read with `TransportType::from_db_label`, NOT
/// `FromStr`: toasty's embed stores `http_upgrade`/`x_http` where the wire form
/// says `httpupgrade`/`xhttp`, and `FromStr` rejects those — which would
/// silently persist a ZERO weight for every such link while every typed path
/// computes a real one, splitting the stored page order from the in-memory
/// comparator. Verified against a real feed (145 `http_upgrade` + 169 `x_http`
/// protocol rows).
#[must_use]
pub fn weight_from_discriminators(
    transport: Option<&str>,
    security: Option<&str>,
    sni: Option<&str>,
    fp: Option<&str>,
) -> ConfigWeight {
    let (Some(transport), Some(security)) = (
        transport.and_then(TransportType::from_db_label),
        security.and_then(|s| s.parse::<SecurityType>().ok()),
    ) else {
        return ZERO_WEIGHT;
    };
    weight_of(transport, security, sni, fp)
}

/// Compute the stored keys for one endpoint. `None` when it has no links: the
/// page only ever lists endpoints that have at least one.
#[must_use]
pub fn compute_rank(
    endpoint_id: EndpointId,
    domain: &str,
    sub_domain: &str,
    addr: Vec<u8>,
    dns_unresolved: bool,
    links: &[RankLink],
) -> Option<RankRow> {
    compute_rank_with(
        endpoint_id,
        domain,
        sub_domain,
        addr,
        dns_unresolved,
        links,
        NO_SEEN,
        None,
    )
}

/// [`compute_rank`] with the endpoint's source-membership claim and an
/// optional proven verdict derived from the persisted link states.
pub(crate) fn compute_rank_with(
    endpoint_id: EndpointId,
    domain: &str,
    sub_domain: &str,
    addr: Vec<u8>,
    dns_unresolved: bool,
    links: &[RankLink],
    group_last_seen: i64,
    proven_override: Option<bool>,
) -> Option<RankRow> {
    // The representative link: the live-first rule (spec
    // `2026-10-20-stab-alive-design` D3), the ONE statement in
    // `representative_index`. Its OWN stab is what the stored column reports —
    // the same link the bin/weight came from, so the stored stab and the
    // stored key cannot describe different links.
    let (representative, (bin, stab, neg_weight, _, _)) =
        representative_index(links, dns_unresolved)?;
    // `alive` is the representative's `State::Alive` predicate: a live ring
    // sample AND no failure marker. Without the marker term a fully failing
    // endpoint kept band 0 and sorted between working servers.
    let alive = links.get(representative).is_some_and(RankLink::is_alive);
    // `proven` is ENDPOINT-level and NOT the representative's: a link that has
    // worked in its window keeps the endpoint in `Successful` even when a
    // sibling is the representative (an untested sibling outranks a failed
    // one). Purged links never contribute — a verdict retired them.
    //
    // A DNS-unresolved endpoint is NOT proven, even when a link's ring holds a
    // success: the host cannot be dialled, so it is not in the working pool.
    // The old law excluded it structurally (its links collapse to bin 15, never
    // 0..=5); under the proven-first partition that exclusion has to be stated.
    //
    // The same correction as the bin law: an endpoint whose link was
    // MEASURED is not "unresolved" (the probe dialled the name and the OS
    // resolved it, without persisting the resolution), so a measured link
    // proves the endpoint exactly as it would for an IP-literal host. Without
    // this, a DNS endpoint the probe reached was excluded from `Successful`
    // for the same reason it was filed in the DNS band.
    let measured_any = links.iter().any(|l| l.measured.is_some());
    let proven = proven_override.unwrap_or_else(|| {
        (!dns_unresolved || measured_any) && links.iter().any(|l| !l.purged && l.proven)
    });
    // D10's claim is the MAXIMUM across every link (purged included), the
    // endpoint's newest source membership, the connect stamp and the success
    // stamp. A fresh group membership therefore keeps an endpoint whose links
    // are old out of Purgatory; `bin == 16` still sinks an all-purged row.
    let newest_seen = links
        .iter()
        .map(|l| l.seen_secs.max(l.last_used_secs.unwrap_or(NO_SEEN)))
        .max()
        .unwrap_or(NO_SEEN)
        .max(group_last_seen);
    // The minimum key's weight term is `u64::MAX - weight`; invert it back.
    let weight = ConfigWeight::from_be_bytes((u64::MAX - neg_weight).to_be_bytes());
    Some(RankRow {
        rank: EndpointRank {
            endpoint_id,
            bin: i64::from(bin),
            domain: domain.to_string(),
            sub_domain: sub_domain.to_string(),
            addr,
            stab: i64::from(stab),
            proven: i64::from(proven),
            newest_seen,
        },
        weight,
        alive,
    })
}

/// Keys for a whole row (the backfill/typed entry point).
#[must_use]
pub fn rank_of_row(row: &EndpointRow) -> Option<RankRow> {
    let links: Vec<RankLink> = row
        .links
        .iter()
        .map(|link| {
            let weight = row
                .protocols
                .get(&link.protocol_id)
                .map_or(ZERO_WEIGHT, weight_of_protocol);
            RankLink::new(link, weight)
        })
        .collect();
    compute_rank(
        row.endpoint.id,
        &row.endpoint.domain,
        &row.endpoint.sub_domain,
        endpoint_addr_key(row),
        dns_unresolved(row),
        &links,
    )
}

// ── Persistence ─────────────────────────────────────────────────────────
//
// A side table, not a `toasty` model: adding a model would need `push_schema`
// (skipped at the current tag) and therefore a tag bump, which decision 4
// defines as a full wipe. `CREATE TABLE IF NOT EXISTS` is additive and
// idempotent, so an existing database keeps its rows, and dropping the table
// restores the previous behaviour.
//
// Reads and writes inline their integer ids instead of binding them: the
// engine parses ~0.8 ms per bound parameter (200 ids = 174 ms; the same
// statement with literals = 9.7 ms), which would dominate every refresh.

/// Rows per bulk statement.
pub(crate) const RANK_CHUNK: usize = 400;

/// `last_seen_at` slice width for the directional reband sweep (T2):
/// seven days bounds each sweep statement's probe set while keeping the
/// window count small over a multi-year tail.
const REBAND_WINDOW_SECS: i64 = 7 * 24 * 60 * 60;

/// Column order the bulk insert writes (explicit so a schema reorder cannot
/// silently mis-map values).
///
/// Fill the ordering keys and heal stale ones. The table's DDL (and its
/// indexes) now lives in `crate::schema::ddl`, run by the migration runner
/// before this; this is the DATA half, once per open.
///
/// One transaction, so the fill and the heal land together and no implicit
/// write lock outlives the call (leaving one behind made the next writer on the
/// pool time out with "database is locked").
pub(crate) async fn ensure(conn: &mut toasty::Connection) -> crate::Result<()> {
    let mut tx = conn
        .transaction_builder()
        .mode(TransactionMode::Immediate)
        .begin()
        .await?;
    let result = ensure_in(&mut tx).await;
    match result {
        Ok(()) => tx.commit().await?,
        Err(e) => return Err(e),
    }
    Ok(())
}

async fn ensure_in(conn: &mut impl toasty::Executor) -> crate::Result<()> {
    // The DDL that used to open this function — the two `ALTER TABLE ADD
    // COLUMN`s, the covering/band-window indexes and the meta table — now
    // lives in `crate::schema::ddl` and runs from the migration runner BEFORE
    // this call (`Database::open`). What remains is DATA: heal absent rows and
    // recompute keys whose weight tables changed.
    //
    // The compiled weight tables are opinions that live in code, so an upgrade
    // can invalidate every stored weight. This check MUST sit on the populated
    // branch below: an upgraded database takes the `> 0` path, and a NULL-based
    // fill cannot help it — `ADD COLUMN … NOT NULL DEFAULT` materializes
    // "worst" for every pre-existing row, so there are no NULLs to find.
    // Absence of the meta table reads as a mismatch too: that is exactly "this
    // database predates the weight".
    let stored_version = scalar_i64(
        conn,
        "SELECT weight_version FROM rank_weight_meta WHERE id = 0",
    )
    .await
    .unwrap_or(0);
    let weight_stale = stored_version != KEY_INPUTS_VERSION;

    if scalar_i64(conn, "SELECT COUNT(*) FROM endpoint_rank").await? > 0 {
        // A database whose keys are absent or stale (written before a refresh
        // path existed, or by a path that bypassed one) heals here rather than
        // hiding rows from the page.
        repair_missing(conn).await?;
        // The V24 step drops `link_state`/`endpoint_state`; rebuild them before
        // the scope repair looks for missing domain rows.
        ensure_link_states(conn).await?;
        repair_missing_scopes(conn).await?;
        // One-time band backfill for rows that predate the column:
        // `repair_missing` fills only ABSENT rows, so an existing rank row
        // carries a NULL band until it is next refreshed. Fill them once here.
        backfill_bands(conn).await?;
        if weight_stale {
            let written = backfill_all(conn).await?;
            stamp_weight_version(conn).await?;
            tracing::info!(target: "leas_db",
                stored = stored_version, want = KEY_INPUTS_VERSION, written,
                "endpoint_rank: key inputs changed, keys recomputed");
        }
        return Ok(());
    }
    let written = backfill_all(conn).await?;
    stamp_weight_version(conn).await?;
    tracing::info!(target: "leas_db", "endpoint_rank: backfilled {written} rows");
    ensure_link_states(conn).await?;
    Ok(())
}

/// Derive every link state in one scan, without touching rank keys.
pub(crate) async fn rebuild_all_states(conn: &mut impl toasty::Executor) -> crate::Result<()> {
    let cutoff = crate::models_toasty::now_epoch()
        - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed);
    let rows = toasty::sql::query(
        "SELECT ps.protocol_id, ps.endpoint_id, ps.error_kind, \
         ps.latency_real_delay, ps.latency_fast_delay, ps.last_seen_at, \
         ps.stab_mask, ps.stab_len, ps.purge_reason, pr.testability, pr.reason_code, \
         e.domain, EXISTS (SELECT 1 FROM endpoint_ip ip WHERE ip.endpoint_id = e.id) \
         FROM profile_stats ps LEFT JOIN protocols pr ON pr.id = ps.protocol_id \
         JOIN endpoints e ON e.id = ps.endpoint_id",
    )
    .exec(conn)
    .await?;
    let mut states = Vec::with_capacity(rows.len());
    for row in &rows {
        let Value::Record(record) = row else { continue };
        let field = |i: usize| record.fields.get(i);
        let (Some(protocol_id), Some(endpoint_id)) =
            (field(0).and_then(as_i64), field(1).and_then(as_i64))
        else {
            continue;
        };
        let real = field(3)
            .and_then(as_i64)
            .and_then(|d| i32::try_from(d).ok());
        let fast = field(4)
            .and_then(as_i64)
            .and_then(|d| i32::try_from(d).ok());
        let measurement = match (real, fast) {
            (Some(delay), _) => Some(leas_linkstate::Measurement::new(
                leas_linkstate::MeasurementKind::Real,
                delay,
            )),
            (None, Some(delay)) => Some(leas_linkstate::Measurement::new(
                leas_linkstate::MeasurementKind::Fast,
                delay,
            )),
            (None, None) => None,
        };
        let failure = field(2)
            .and_then(as_text)
            .and_then(parse_error_kind)
            .map(|kind| {
                leas_linkstate::FailureFact::new(
                    match kind {
                        ProfileErr::Real => leas_linkstate::FailureKind::Real,
                        ProfileErr::Fast => leas_linkstate::FailureKind::Fast,
                        ProfileErr::Name => leas_linkstate::FailureKind::Name,
                    },
                    None,
                )
            });
        let testability = leas_linkstate::Testability::from_parts(
            field(9)
                .and_then(as_i64)
                .unwrap_or(2)
                .clamp(0, 2)
                .try_into()
                .unwrap_or(2),
            field(10)
                .and_then(as_i64)
                .and_then(|v| u16::try_from(v).ok()),
        )
        .unwrap_or_else(|_| leas_linkstate::Testability::unknown());
        let protocol = leas_linkstate::ProtocolFacts::new(protocol_id, testability, 0);
        let endpoint = leas_linkstate::EndpointFacts::new(
            endpoint_id,
            field(11).and_then(as_text).is_some_and(|d| !d.is_empty())
                && field(12).and_then(as_i64).unwrap_or(0) == 0,
        );
        let raw_mask = field(6).and_then(as_i64).unwrap_or(0).cast_unsigned();
        let raw_len = u8::try_from(
            field(7)
                .and_then(as_i64)
                .unwrap_or(0)
                .clamp(0, i64::from(STAB_WINDOW)),
        )
        .unwrap_or(0);
        let link = leas_linkstate::LinkFacts::new(
            leas_linkstate::LinkKey::new(protocol_id, endpoint_id),
            leas_linkstate::Ring::from_raw(raw_mask, raw_len),
            measurement,
            failure,
            field(8).and_then(as_text).is_some(),
            field(5).and_then(as_i64).unwrap_or(0),
            false,
        );
        let view = leas_linkstate::LinkView::new(&protocol, &endpoint, &link);
        let purged = view.purged();
        let domain = leas_linkstate::LinkDomain::classify(
            purged,
            field(5).and_then(as_i64).unwrap_or(0),
            cutoff,
        )
        .as_u8();
        states.push(LinkStateRow {
            protocol_id,
            endpoint_id,
            state: view.state().as_u8(),
            purged,
            domain,
        });
    }
    write_link_states(conn, &states).await
}

/// Rebuild `link_state` when its law version changed or the table is empty.
/// The refresh is the same one every write path uses, so the derived state
/// cannot fork.
async fn ensure_link_states(conn: &mut impl toasty::Executor) -> crate::Result<()> {
    let stored = scalar_i64(
        conn,
        "SELECT state_version FROM rank_weight_meta WHERE id = 0",
    )
    .await
    .unwrap_or(0);
    let count = scalar_i64(conn, "SELECT COUNT(*) FROM link_state").await?;
    let links = scalar_i64(conn, "SELECT COUNT(*) FROM profile_stats").await?;
    if stored == LINK_STATE_VERSION && count == links {
        return Ok(());
    }
    let rows = toasty::sql::query("SELECT endpoint_id FROM endpoint_rank")
        .exec(conn)
        .await?;
    let ids: Vec<EndpointId> = rows
        .iter()
        .filter_map(|row| match row {
            Value::Record(record) => match record.fields.first() {
                Some(Value::I64(id)) => Some(EndpointId::new(*id)),
                _ => None,
            },
            _ => None,
        })
        .collect();
    // Derive states directly: rebuilding only states must not recompute every
    // endpoint's rank key (the per-endpoint refresh made a 171k-link first open
    // take 43.8 s in release).
    rebuild_all_states(conn).await?;
    // The bulk rebuild does not carry the per-row `EXISTS` guard; remove any
    // state whose link vanished during the rebuild.
    toasty::sql::query(crate::schema::ddl::LINK_STATE_ORPHAN_SWEEP)
        .exec(conn)
        .await?;
    toasty::sql::query(crate::schema::ddl::ENDPOINT_STATE_ORPHAN_SWEEP)
        .exec(conn)
        .await?;
    // The rebuild changed which links are Alive/Degraded; the rank column is a
    // second projection of that verdict, not the ring's historical success.
    toasty::sql::query(
        "UPDATE endpoint_rank SET rank_proven = CASE WHEN EXISTS (\
           SELECT 1 FROM link_state ls WHERE ls.endpoint_id = endpoint_rank.endpoint_id \
             AND ls.purged = 0 AND ls.state IN (0, 1)) THEN 1 ELSE 0 END",
    )
    .exec(conn)
    .await?;
    toasty::sql::query(format!(
        "INSERT INTO rank_weight_meta (id, weight_version, state_version) \
         VALUES (0, {KEY_INPUTS_VERSION}, {LINK_STATE_VERSION}) \
         ON CONFLICT(id) DO UPDATE SET state_version = excluded.state_version"
    ))
    .exec(conn)
    .await?;
    tracing::info!(target: "leas_db", endpoints = ids.len(), "link_state: rebuilt");
    Ok(())
}

/// Record the key-input version, so the next open can tell whether the stored
/// keys were produced by the code that is running now.
async fn stamp_weight_version(conn: &mut impl toasty::Executor) -> crate::Result<()> {
    toasty::sql::query(format!(
        "INSERT INTO rank_weight_meta (id, weight_version) VALUES (0, {KEY_INPUTS_VERSION}) \
         ON CONFLICT(id) DO UPDATE SET weight_version = excluded.weight_version"
    ))
    .exec(conn)
    .await?;
    Ok(())
}

/// Fill `band` for rows that predate the column (`band IS NULL`) — the
/// non-destructive upgrade's one-time cost. Same three-way derivation as
/// `write`'s follow-up: stale → 2, alive → 0, otherwise 1.
async fn backfill_bands(conn: &mut impl toasty::Executor) -> crate::Result<()> {
    if scalar_i64(
        conn,
        "SELECT COUNT(*) FROM endpoint_rank WHERE band IS NULL",
    )
    .await?
        == 0
    {
        return Ok(());
    }
    let threshold = crate::models_toasty::now_epoch()
        - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed);
    toasty::sql::query(format!(
        "UPDATE endpoint_rank SET \
         band = CASE WHEN rank_bin = 16 OR rank_newest_seen < {threshold} THEN 2 \
                     WHEN rank_alive = 1 THEN 0 ELSE 1 END \
         WHERE band IS NULL"
    ))
    .exec(conn)
    .await?;
    Ok(())
}

/// One integer from a single-value query.
async fn scalar_i64(conn: &mut impl toasty::Executor, sql: &str) -> crate::Result<i64> {
    let rows = toasty::sql::query(sql).exec(conn).await?;
    Ok(rows
        .first()
        .and_then(|row| match row {
            Value::Record(record) => record.fields.first().cloned(),
            _ => None,
        })
        .and_then(|v| match v {
            Value::I64(n) => Some(n),
            _ => None,
        })
        .unwrap_or(0))
}

/// Statement shape for the prepared rank write.
///
/// Guard-form upsert (2026-12-12 DB optimization T3, lab-gated by
/// `wc_rank_chunk_ab`: steady-state ~105 ms vs ~7.2 s REPLACE per 4,000
/// unchanged tuples in debug): `IS NOT` compares inside the statement, so
/// an unchanged row is a no-op conflict — no delete+insert, no index
/// churn — and no pre-read enters the chunk transaction. Same pattern as
/// `LINK_STATE_SPEC`.
const RANK_SPEC: crate::bulk::BulkSpec = crate::bulk::BulkSpec {
    prefix: "/*leas:prepared*/ INSERT INTO endpoint_rank (endpoint_id, rank_bin, rank_stab, rank_proven, rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, rank_alive, band) VALUES ",
    suffix: " ON CONFLICT(endpoint_id) DO UPDATE SET \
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
    cols: 11,
    width: 100,
};

/// Per-domain rank write. `domain` is `0` Active, `1` Purgatory.
const SCOPE_RANK_SPEC: crate::bulk::BulkSpec = crate::bulk::BulkSpec {
    prefix: "/*leas:prepared*/ INSERT INTO endpoint_rank_scope (endpoint_id, domain, band, rank_bin, rank_stab, rank_proven, rank_weight, rank_domain, rank_sub_domain, rank_addr, rank_newest_seen, rank_alive) VALUES ",
    suffix: " ON CONFLICT(endpoint_id, domain) DO UPDATE SET \
              band = excluded.band, rank_bin = excluded.rank_bin, \
              rank_stab = excluded.rank_stab, rank_proven = excluded.rank_proven, \
              rank_weight = excluded.rank_weight, rank_domain = excluded.rank_domain, \
              rank_sub_domain = excluded.rank_sub_domain, rank_addr = excluded.rank_addr, \
              rank_newest_seen = excluded.rank_newest_seen, rank_alive = excluded.rank_alive \
              WHERE endpoint_rank_scope.band IS NOT excluded.band \
                OR endpoint_rank_scope.rank_bin IS NOT excluded.rank_bin \
                OR endpoint_rank_scope.rank_stab IS NOT excluded.rank_stab \
                OR endpoint_rank_scope.rank_proven IS NOT excluded.rank_proven \
                OR endpoint_rank_scope.rank_weight IS NOT excluded.rank_weight \
                OR endpoint_rank_scope.rank_domain IS NOT excluded.rank_domain \
                OR endpoint_rank_scope.rank_sub_domain IS NOT excluded.rank_sub_domain \
                OR endpoint_rank_scope.rank_addr IS NOT excluded.rank_addr \
                OR endpoint_rank_scope.rank_newest_seen IS NOT excluded.rank_newest_seen \
                OR endpoint_rank_scope.rank_alive IS NOT excluded.rank_alive",
    cols: 12,
    width: 100,
};

/// Upsert one scope's rank rows.
async fn write_scopes(
    conn: &mut impl toasty::Executor,
    rows: &[(u8, RankRow)],
) -> crate::Result<usize> {
    let threshold = crate::models_toasty::now_epoch()
        - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed);
    let mut sink = crate::bulk::BulkSink::new(&SCOPE_RANK_SPEC);
    for (domain, row) in rows {
        let r = &row.rank;
        let alive = i64::from(row.alive);
        let band = leas_linkstate::rank::band(
            r.newest_seen,
            threshold,
            u8::try_from(r.bin).unwrap_or(16),
            alive == 1,
        );
        sink.push(
            conn,
            vec![
                i64_value(r.endpoint_id.get()),
                i64_value(i64::from(*domain)),
                i64_value(i64::from(band)),
                i64_value(r.bin),
                i64_value(r.stab),
                i64_value(r.proven),
                blob_value(&row.weight.to_be_bytes()),
                text_value(&r.domain),
                text_value(&r.sub_domain),
                blob_value(&r.addr),
                i64_value(r.newest_seen),
                i64_value(alive),
            ],
        )
        .await?;
    }
    sink.finish(conn).await?;
    Ok(rows.len())
}

/// Compute the Active and Purgatory rank rows for one endpoint.
fn scope_rows(
    endpoint_id: EndpointId,
    domain: &str,
    sub_domain: &str,
    addr: &[u8],
    dns_unresolved: bool,
    links: &[RankLink],
    cutoff: i64,
) -> Vec<(u8, RankRow)> {
    let mut out = Vec::with_capacity(2);
    for (code, wanted) in [
        (0u8, leas_linkstate::LinkDomain::Active),
        (1, leas_linkstate::LinkDomain::Purgatory),
    ] {
        let subset: Vec<RankLink> = links
            .iter()
            .filter(|link| {
                leas_linkstate::LinkDomain::classify(link.purged, link.seen_secs, cutoff) == wanted
            })
            .copied()
            .collect();
        if subset.is_empty() {
            continue;
        }
        if let Some(row) = compute_rank_with(
            endpoint_id,
            domain,
            sub_domain,
            addr.to_vec(),
            dns_unresolved,
            &subset,
            0,
            None,
        ) {
            out.push((code, row));
        }
    }
    out
}

/// Upsert the rank rows on the caller's executor, one multi-row statement per
/// chunk.
///
/// Per-row `upsert_by_endpoint_id` costs ~1.2 ms per statement on this engine,
/// so a flush window's 400 endpoints took ~470 ms and a 7.7k-endpoint import
/// ~8 s of key writes; this form does the same rows in one statement per chunk
/// (measured ~10× cheaper). The values are inlined for the same reason the
/// reads are: they are integers the database produced, never user text, and
/// the engine charges ~0.8 ms per bound parameter.
pub(crate) async fn write(
    conn: &mut impl toasty::Executor,
    ranks: &[RankRow],
) -> crate::Result<usize> {
    let threshold = crate::models_toasty::now_epoch()
        - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed);
    let mut sink = crate::bulk::BulkSink::new(&RANK_SPEC);
    for row in ranks {
        let r = &row.rank;
        let alive = i64::from(row.alive);
        let band = leas_linkstate::rank::band(
            r.newest_seen,
            threshold,
            u8::try_from(r.bin).unwrap_or(16),
            alive == 1,
        );
        sink.push(
            conn,
            vec![
                i64_value(r.endpoint_id.get()),
                i64_value(r.bin),
                i64_value(r.stab),
                i64_value(r.proven),
                blob_value(&row.weight.to_be_bytes()),
                text_value(&r.domain),
                text_value(&r.sub_domain),
                blob_value(&r.addr),
                i64_value(r.newest_seen),
                i64_value(alive),
                i64_value(i64::from(band)),
            ],
        )
        .await?;
    }
    sink.finish(conn).await?;
    Ok(ranks.len())
}

const fn i64_value(value: i64) -> toasty_core::driver::operation::TypedValue {
    toasty_core::driver::operation::TypedValue {
        value: Value::I64(value),
        ty: toasty_core::schema::db::Type::Integer(8),
    }
}

fn text_value(value: &str) -> toasty_core::driver::operation::TypedValue {
    toasty_core::driver::operation::TypedValue {
        value: Value::String(value.to_owned()),
        ty: toasty_core::schema::db::Type::Text,
    }
}

fn blob_value(value: &[u8]) -> toasty_core::driver::operation::TypedValue {
    toasty_core::driver::operation::TypedValue {
        value: Value::Bytes(value.to_vec()),
        ty: toasty_core::schema::db::Type::Blob,
    }
}

/// One derived link-state row.
struct LinkStateRow {
    protocol_id: i64,
    endpoint_id: i64,
    state: u8,
    purged: bool,
    domain: u8,
}

/// Bulk shape for the startup/full rebuild.
const LINK_STATE_SPEC: crate::bulk::BulkSpec = crate::bulk::BulkSpec {
    prefix: "/*leas:prepared*/ INSERT INTO link_state (protocol_id, endpoint_id, state, purged, domain) VALUES ",
    suffix: " ON CONFLICT(protocol_id, endpoint_id) DO UPDATE SET \
              state = excluded.state, purged = excluded.purged, domain = excluded.domain \
              WHERE link_state.state != excluded.state \
                OR link_state.purged != excluded.purged \
                OR link_state.domain != excluded.domain",
    cols: 5,
    // Rebuild rows are tiny; a wider statement cuts 171k rows from 429
    // prepared statements to 86 on a real feed.
    width: 2000,
};

/// Upsert the touched links' states. Small (per-refresh) batches keep the
/// `EXISTS` guard against a concurrent delete; a full rebuild uses one bulk
/// statement per chunk, because a per-row statement over 170k links dominates
/// startup. An orphan sweep after the rebuild backs the bulk path.
async fn write_link_states(
    conn: &mut impl toasty::Executor,
    states: &[LinkStateRow],
) -> crate::Result<()> {
    if states.len() >= 64 {
        let mut sink = crate::bulk::BulkSink::new(&LINK_STATE_SPEC);
        for row in states {
            sink.push(
                conn,
                vec![
                    i64_value(row.protocol_id),
                    i64_value(row.endpoint_id),
                    i64_value(i64::from(row.state)),
                    i64_value(i64::from(row.purged)),
                    i64_value(i64::from(row.domain)),
                ],
            )
            .await?;
        }
        sink.finish(conn).await?;
        // The bulk path has no per-row EXISTS guard; remove any orphan that a
        // concurrent delete produced before deriving the summaries.
        toasty::sql::query(crate::schema::ddl::LINK_STATE_ORPHAN_SWEEP)
            .exec(conn)
            .await?;
        write_endpoint_states(conn, states).await?;
        return Ok(());
    }
    for row in states {
        let purged = i64::from(row.purged);
        toasty::sql::query(format!(
            "INSERT INTO link_state (protocol_id, endpoint_id, state, purged, domain) \
             SELECT {p}, {e}, {s}, {u}, {d} \
             WHERE EXISTS (SELECT 1 FROM profile_stats ps \
               WHERE ps.protocol_id = {p} AND ps.endpoint_id = {e}) \
             ON CONFLICT(protocol_id, endpoint_id) DO UPDATE SET \
               state = excluded.state, purged = excluded.purged, domain = excluded.domain \
             WHERE link_state.state != excluded.state \
               OR link_state.purged != excluded.purged \
               OR link_state.domain != excluded.domain",
            p = row.protocol_id,
            e = row.endpoint_id,
            s = row.state,
            u = purged,
            d = row.domain,
        ))
        .exec(conn)
        .await?;
    }
    write_endpoint_states(conn, states).await?;
    Ok(())
}

/// Recompute the endpoint state masks from the PERSISTED link states for the
/// touched endpoints. Deriving them from the pre-write vector could retain a
/// state whose link a concurrent delete (or the bulk orphan sweep) removed.
async fn write_endpoint_states(
    conn: &mut impl toasty::Executor,
    states: &[LinkStateRow],
) -> crate::Result<()> {
    let mut ids: Vec<i64> = states.iter().map(|row| row.endpoint_id).collect();
    ids.sort_unstable();
    ids.dedup();
    for chunk in ids.chunks(400) {
        let list = chunk
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        // Upsert FIRST, then remove only endpoints with no surviving link.
        // Deleting first would expose a window with no summary, and a failed
        // insert after the delete would leave it lost until a full rebuild.
        // DISTINCT is required: two links in the same state must not carry
        // (e.g. two Alive rows sum to 2, which is the Degraded bit).
        toasty::sql::query(format!(
            "INSERT INTO endpoint_state (endpoint_id, active_mask, purgatory_mask) \
             SELECT endpoint_id, \
               COALESCE(SUM(DISTINCT CASE WHEN domain = 0 THEN 1 << state END), 0), \
               COALESCE(SUM(DISTINCT CASE WHEN domain != 0 THEN 1 << state END), 0) \
             FROM link_state WHERE endpoint_id IN ({list}) GROUP BY endpoint_id \
             ON CONFLICT(endpoint_id) DO UPDATE SET \
               active_mask = excluded.active_mask, purgatory_mask = excluded.purgatory_mask"
        ))
        .exec(conn)
        .await?;
        toasty::sql::query(format!(
            "DELETE FROM endpoint_state WHERE endpoint_id IN ({list}) \
             AND NOT EXISTS (SELECT 1 FROM link_state ls \
               WHERE ls.endpoint_id = endpoint_state.endpoint_id)"
        ))
        .exec(conn)
        .await?;
    }
    Ok(())
}

/// The raw facts the rank law needs, straight from the stored columns.
struct RawEndpoint {
    domain: String,
    sub_domain: String,
    addr: Vec<u8>,
    dns_unresolved: bool,
}

impl crate::Database {
    /// Create the keys of any endpoint that has links but no rank row.
    ///
    /// The page drives from `endpoint_rank`, so a write that bypassed the
    /// refresh would hide its endpoint until this ran. It runs at `open` and
    /// is available to callers that write links outside the normal paths
    /// (fixtures, maintenance scripts).
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn repair_endpoint_ranks(&self) -> crate::Result<usize> {
        let db = self;
        crate::retry_on_busy(
            move || async move {
                let mut conn = db.connection().await?;
                let written = repair_missing(&mut conn).await?;
                ensure_link_states(&mut conn).await?;
                repair_missing_scopes(&mut conn).await?;
                Ok(written)
            },
            5,
        )
        .await
    }
    /// Recompute the stored ordering keys for `endpoint_ids`.
    ///
    /// Called by every write path that can change a link, so a stored key is
    /// never older than the write that invalidated it.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn refresh_endpoint_ranks(
        &self,
        endpoint_ids: &[EndpointId],
    ) -> crate::Result<usize> {
        let db = self;
        let endpoint_ids = endpoint_ids.to_vec();
        crate::retry_on_busy(
            move || {
                let endpoint_ids = endpoint_ids.clone();
                async move {
                    let _gate = db.write_guard().await;
                    let mut conn = db.connection().await?;
                    let mut tx = conn
                        .transaction_builder()
                        .mode(TransactionMode::Immediate)
                        .begin()
                        .await?;
                    let n = refresh(&mut tx, &endpoint_ids).await?;
                    tx.commit().await?;
                    Ok(n)
                }
            },
            5,
        )
        .await
    }

    /// The persisted state of every link of `endpoint_ids`, for a batch that
    /// must filter LINKS (not just the endpoints its page selected).
    pub async fn link_states_for_endpoints(
        &self,
        endpoint_ids: &[EndpointId],
    ) -> crate::Result<HashMap<(i64, i64), (leas_linkstate::State, bool, leas_linkstate::LinkDomain)>>
    {
        let mut conn = self.connection().await?;
        let mut out = HashMap::new();
        for chunk in endpoint_ids.chunks(RANK_CHUNK) {
            let list = chunk
                .iter()
                .map(|id| id.get().to_string())
                .collect::<Vec<_>>()
                .join(",");
            let rows = toasty::sql::query(format!(
                "SELECT protocol_id, endpoint_id, state, purged, domain FROM link_state \
                 WHERE endpoint_id IN ({list})"
            ))
            .exec(&mut conn)
            .await?;
            for row in &rows {
                let Value::Record(record) = row else { continue };
                let (
                    Some(Value::I64(protocol_id)),
                    Some(Value::I64(endpoint_id)),
                    Some(Value::I64(state)),
                    purged,
                    domain,
                ) = (
                    record.fields.first(),
                    record.fields.get(1),
                    record.fields.get(2),
                    record.fields.get(3),
                    record.fields.get(4),
                )
                else {
                    continue;
                };
                let Ok(state) = u8::try_from(*state)
                    .map_err(|_| ())
                    .and_then(|s| leas_linkstate::State::from_u8(s).map_err(|_| ()))
                else {
                    continue;
                };
                let purged = matches!(purged, Some(Value::I64(1)));
                let domain = match domain {
                    Some(Value::I64(1)) => leas_linkstate::LinkDomain::Purgatory,
                    Some(Value::I64(_)) => leas_linkstate::LinkDomain::Active,
                    _ => continue,
                };
                out.insert((*protocol_id, *endpoint_id), (state, purged, domain));
            }
        }
        Ok(out)
    }

    /// Set the Active-view TTL used to materialize `band` (startup + settings
    /// save). Band is stored against `now − ttl`, so this must match the ttl
    /// the page's view means by "Active".
    pub fn set_band_ttl_secs(&self, secs: i64) {
        set_active_ttl_secs(secs);
    }

    /// Directional reband sweep: demote endpoints whose newest LIVE link has
    /// aged past the Active threshold (`band` 0/1 → 2). Monotonic and
    /// continuity-independent — it seeks exactly the drifted rows through the
    /// `(band, rank_newest_seen)` index, so an arbitrary downtime gap is
    /// corrected in one range scan (not a fixed window that a long gap could
    /// skip). Run at startup after the ttl is set (before the first page) and
    /// on the retention tick.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn reband_expired(&self) -> crate::Result<()> {
        let threshold = crate::models_toasty::now_epoch()
            - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed);
        self.reband_below(threshold, REBAND_WINDOW_SECS).await
    }

    /// Time-sliced directional reband (2026-12-12 DB optimization T2): the
    /// candidate set is unchanged (`last_seen_at < threshold`, domain-0 link
    /// exists), but the sweep now walks `window_secs`-wide `last_seen_at`
    /// slices and refreshes in `RANK_CHUNK` groups, so no single statement
    /// scans/probes the whole tail and no single refresh writes it in one
    /// transaction. The union of slices is exactly the old predicate; a row
    /// at `last_seen_at == threshold` belongs to no slice (strict `<`), and
    /// an endpoint with links in several slices is refreshed more than once
    /// (idempotent). Whole-sweep variants (persisted high-water mark /
    /// rollup from `rank_newest_seen`) were rejected for this pass: the
    /// fresh-but-purged re-import case (ADR 0006) makes a windowed-by-
    /// previous-threshold scan miss rows whose `last_seen_at` did not move.
    pub(crate) async fn reband_below(&self, threshold: i64, window_secs: i64) -> crate::Result<()> {
        let db = self;
        crate::retry_on_busy(
            move || async move {
                let mut conn = db.connection().await?;
                // Drive from the selective clock (`last_seen_at` is 12 % of
                // the table), not from `link_state` (172 k rows; `domain = 0`
                // is 76 % of them, and an index on that flag is 3.7x slower).
                let start_row = toasty::sql::query(format!(
                    "SELECT min(last_seen_at) FROM profile_stats \
                     WHERE last_seen_at < {threshold}"
                ))
                .exec(&mut conn)
                .await?;
                let Some(start) = start_row
                    .first()
                    .and_then(|row| match row {
                        Value::Record(record) => record.fields.first(),
                        _ => None,
                    })
                    .and_then(|v| match v {
                        Value::I64(n) => Some(*n),
                        _ => None,
                    })
                else {
                    return Ok(());
                };
                let step = window_secs.max(1);
                let mut lo = start;
                while lo < threshold {
                    let hi = lo.saturating_add(step).min(threshold);
                    let rows = toasty::sql::query(format!(
                        "SELECT DISTINCT ps.endpoint_id FROM profile_stats ps \
                         WHERE ps.last_seen_at >= {lo} AND ps.last_seen_at < {hi} \
                         AND EXISTS (\
                           SELECT 1 FROM link_state ls \
                           WHERE ls.protocol_id = ps.protocol_id \
                             AND ls.endpoint_id = ps.endpoint_id AND ls.domain = 0)"
                    ))
                    .exec(&mut conn)
                    .await?;
                    let ids: Vec<EndpointId> = rows
                        .iter()
                        .filter_map(|row| match row {
                            Value::Record(record) => match record.fields.first() {
                                Some(Value::I64(id)) => Some(EndpointId::new(*id)),
                                _ => None,
                            },
                            _ => None,
                        })
                        .collect();
                    if ids.is_empty() {
                        // Jump over empty time: with a legacy row at
                        // `last_seen_at = 0` the fixed step would otherwise
                        // issue one statement per 7 days back to the epoch
                        // (~2,900 statements for one sweep).
                        let rows = toasty::sql::query(format!(
                            "SELECT min(last_seen_at) FROM profile_stats \
                             WHERE last_seen_at >= {hi} AND last_seen_at < {threshold}"
                        ))
                        .exec(&mut conn)
                        .await?;
                        lo = rows
                            .first()
                            .and_then(|row| match row {
                                Value::Record(record) => record.fields.first(),
                                _ => None,
                            })
                            .and_then(|v| match v {
                                Value::I64(n) => Some(*n),
                                _ => None,
                            })
                            .unwrap_or(threshold);
                        continue;
                    }
                    for chunk in ids.chunks(RANK_CHUNK) {
                        refresh(&mut conn, chunk).await?;
                    }
                    lo = hi;
                }
                Ok(())
            },
            5,
        )
        .await
    }

    /// Full reband: recompute `band` for EVERY row against the current
    /// threshold, in BOTH directions. Used at startup, where the configured
    /// ttl may differ from the open-time default either way (a larger ttl must
    /// PROMOTE rows the default demoted), so the directional sweep alone is not
    /// enough. One indexed pass, once.
    #[tracing::instrument(target = "db_method", skip_all, fields(retries = tracing::field::Empty))]
    pub async fn reband_all(&self) -> crate::Result<()> {
        let db = self;
        crate::retry_on_busy(
            move || async move {
                let mut conn = db.connection().await?;
                // The TTL moves both the materialized domain and every
                // projection of it. A full rebuild is the one path that cannot
                // leave `link_state`, the endpoint masks and the scope ranks
                // disagreeing after a long downtime or a TTL change.
                rebuild_all_states(&mut conn).await?;
                backfill_all(&mut conn).await?;
                Ok(())
            },
            5,
        )
        .await
    }
}

/// Delete rank and state-summary rows whose endpoint no longer has any link.
///
/// The page drives from these tables, so a lingering row would list a linkless
/// endpoint. Called by the deletion owners (`purge_expired`/`delete_endpoints`)
/// rather than on a timer: they are the only writers that remove links. The
/// open-time orphan sweep is the repair path, not the primary cleaner.
pub(crate) async fn prune(
    conn: &mut impl toasty::Executor,
    endpoint_ids: &[EndpointId],
) -> crate::Result<usize> {
    // One statement per 400 ids, not one per id: the typed `delete` path costs
    // ~30 µs of round trip and planning each, and the delete owners pass
    // thousands of ids (a retention sweep), so the loop was thousands of
    // statements inside one transaction. `endpoint_ip::delete_for` already
    // deletes its family this way.
    for chunk in endpoint_ids.chunks(RANK_CHUNK) {
        let ids = chunk
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join(",");
        toasty::sql::statement(format!(
            "DELETE FROM endpoint_rank WHERE endpoint_id IN ({ids})"
        ))
        .exec(&mut *conn)
        .await?;
        toasty::sql::statement(format!(
            "DELETE FROM endpoint_state WHERE endpoint_id IN ({ids})"
        ))
        .exec(&mut *conn)
        .await?;
        toasty::sql::statement(format!(
            "DELETE FROM endpoint_rank_scope WHERE endpoint_id IN ({ids})"
        ))
        .exec(&mut *conn)
        .await?;
    }
    Ok(endpoint_ids.len())
}

/// Smallest packed address key per endpoint (optional endpoint id filter).
async fn first_ip_keys(
    conn: &mut impl toasty::Executor,
    id_list: Option<&str>,
) -> crate::Result<HashMap<i64, Vec<u8>>> {
    let filter = id_list.map_or_else(String::new, |ids| format!(" WHERE endpoint_id IN ({ids})"));
    let rows = toasty::sql::query(format!(
        "SELECT endpoint_id, min(ip_key) FROM endpoint_ip{filter} GROUP BY endpoint_id"
    ))
    .exec(conn)
    .await?;
    let mut out: HashMap<i64, Vec<u8>> = HashMap::new();
    for row in &rows {
        let Value::Record(record) = row else { continue };
        let Some(id) = record.fields.first().and_then(as_i64) else {
            continue;
        };
        if let Some(key) = record.fields.get(1).and_then(as_blob) {
            out.insert(id, key);
        }
    }
    Ok(out)
}

/// Recompute EVERY endpoint's stored keys from its current links.
///
/// For the wholesale resets (`clear_all_stats`), for an upgraded database whose
/// stored weights came from a different version of the compiled tables, and for
/// a database that has no keys at all: every case where nothing narrower is
/// correct, because every link just lost — or never had — the columns the keys
/// are made of.
pub(crate) async fn backfill_all(conn: &mut impl toasty::Executor) -> crate::Result<usize> {
    // Keyset-paged over endpoints that have links: only one bounded page of
    // Endpoint/ProfileStats rows plus its rank inputs lives at a time. The
    // computation is the original backfill law, NOT `refresh`: this path runs
    // before `ensure_link_states` on a fresh DB, where `proven_override` must
    // be `None` (ring-based) rather than derived from freshly written
    // link_state rows, and it must not write link_state rows itself.
    let weights = protocol_weights(conn).await?;
    let has_states = scalar_i64(conn, "SELECT COUNT(*) FROM link_state").await? > 0;
    let cutoff = crate::models_toasty::now_epoch()
        - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed);
    toasty::sql::query("DELETE FROM endpoint_rank_scope")
        .exec(conn)
        .await?;
    let mut written = 0usize;
    let mut last_id: Option<i64> = None;
    loop {
        let filter = last_id.map_or_else(String::new, |id| format!(" AND e.id > {id}"));
        let rows = toasty::sql::query(format!(
            "SELECT e.id FROM endpoints e WHERE \
             EXISTS (SELECT 1 FROM profile_stats p WHERE p.endpoint_id = e.id){filter} \
             ORDER BY e.id LIMIT {RANK_CHUNK}"
        ))
        .exec(conn)
        .await?;
        let ids: Vec<EndpointId> = rows
            .iter()
            .filter_map(|row| match row {
                Value::Record(record) => record.fields.first().and_then(as_i64),
                _ => None,
            })
            .map(EndpointId::new)
            .collect();
        if ids.is_empty() {
            break;
        }
        let full_page = ids.len() >= RANK_CHUNK;
        let last = ids.last().copied().map(EndpointId::get);
        let id_list = ids
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join(",");
        let endpoints: Vec<Endpoint> =
            Endpoint::filter(toasty::stmt::in_list(Endpoint::fields().id(), ids.clone()))
                .exec(conn)
                .await?;
        let links: Vec<ProfileStats> = ProfileStats::filter(toasty::stmt::in_list(
            ProfileStats::fields().endpoint_id(),
            ids.clone(),
        ))
        .exec(conn)
        .await?;
        let addr_keys = first_ip_keys(conn, Some(&id_list)).await?;
        let claims = group_claims(conn, Some(&id_list)).await?;
        let proven = if has_states {
            proven_endpoints(conn, Some(&id_list)).await?
        } else {
            HashMap::new()
        };
        let mut by_endpoint: HashMap<EndpointId, Vec<RankLink>> = HashMap::new();
        for link in links {
            let weight = weights
                .get(&link.protocol_id)
                .copied()
                .unwrap_or(ZERO_WEIGHT);
            by_endpoint
                .entry(link.endpoint_id)
                .or_default()
                .push(RankLink::new(&link, weight));
        }
        let mut scope_ranks: Vec<(u8, RankRow)> = Vec::new();
        let ranks: Vec<RankRow> = endpoints
            .into_iter()
            .filter_map(|endpoint| {
                let links = by_endpoint.remove(&endpoint.id)?;
                let addr = rank_addr(
                    &endpoint.domain,
                    addr_keys.get(&endpoint.id.get()).map(Vec::as_slice),
                );
                let dns_unresolved = dns_unresolved_endpoint(
                    &endpoint.domain,
                    addr_keys.contains_key(&endpoint.id.get()),
                );
                scope_ranks.extend(scope_rows(
                    endpoint.id,
                    &endpoint.domain,
                    &endpoint.sub_domain,
                    &addr,
                    dns_unresolved,
                    &links,
                    cutoff,
                ));
                compute_rank_with(
                    endpoint.id,
                    &endpoint.domain,
                    &endpoint.sub_domain,
                    addr,
                    dns_unresolved,
                    &links,
                    claims.get(&endpoint.id.get()).copied().unwrap_or(NO_SEEN),
                    has_states.then(|| proven.contains_key(&endpoint.id.get())),
                )
            })
            .collect();
        written += write(conn, &ranks).await?;
        write_scopes(conn, &scope_ranks).await?;
        if !full_page {
            break;
        }
        last_id = last;
    }
    Ok(written)
}

/// Every protocol's weight, keyed by protocol id — the one map that lets a
/// `ProfileStats`-only row be turned into a [`RankLink`] with its weight.
pub(crate) async fn protocol_weights(
    conn: &mut impl toasty::Executor,
) -> crate::Result<HashMap<ProtocolId, ConfigWeight>> {
    let rows = toasty::sql::query("SELECT DISTINCT protocol_id FROM profile_stats")
        .exec(conn)
        .await?;
    let ids: Vec<ProtocolId> = rows
        .iter()
        .filter_map(|row| match row {
            Value::Record(record) => record.fields.first().and_then(as_i64),
            _ => None,
        })
        .map(ProtocolId::new)
        .collect();
    protocol_weights_for_ids(conn, &ids).await
}

async fn protocol_weights_for_ids(
    conn: &mut impl toasty::Executor,
    ids: &[ProtocolId],
) -> crate::Result<HashMap<ProtocolId, ConfigWeight>> {
    let mut weights = HashMap::new();
    for chunk in ids.chunks(RANK_CHUNK) {
        let id_list = chunk
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join(",");
        let rows = toasty::sql::query(format!(
            "SELECT id, transport_type, security_type, security_sni, security_fp \
             FROM protocols WHERE id IN ({id_list})"
        ))
        .exec(conn)
        .await?;
        for row in &rows {
            let Value::Record(record) = row else { continue };
            let field = |i: usize| record.fields.get(i);
            let Some(id) = field(0).and_then(as_i64) else {
                continue;
            };
            weights.insert(
                ProtocolId::new(id),
                weight_from_discriminators(
                    field(1).and_then(as_text),
                    field(2).and_then(as_text),
                    field(3).and_then(as_text),
                    field(4).and_then(as_text),
                ),
            );
        }
    }
    Ok(weights)
}

/// Weights for the protocols a caller already names.
///
/// A merge knows the only protocol ids its comparison can touch (the links of
/// the two endpoints), so it must not pay `Protocol::all()`'s whole-table read
/// (~0.47 s at 6 111 rows) per merged pair (issue 018).
pub(crate) async fn protocol_weights_for(
    conn: &mut impl toasty::Executor,
    ids: &[ProtocolId],
) -> crate::Result<HashMap<ProtocolId, ConfigWeight>> {
    protocol_weights_for_ids(conn, ids).await
}

/// Backfill rank rows for endpoints that have links but no row yet.
pub(crate) async fn repair_missing(conn: &mut impl toasty::Executor) -> crate::Result<usize> {
    let rows = toasty::sql::query(
        "SELECT e.id FROM endpoints e WHERE \
         EXISTS (SELECT 1 FROM profile_stats p WHERE p.endpoint_id = e.id) \
         AND NOT EXISTS (SELECT 1 FROM endpoint_rank k WHERE k.endpoint_id = e.id)",
    )
    .exec(conn)
    .await?;
    let ids: Vec<EndpointId> = rows
        .iter()
        .filter_map(|row| match row {
            Value::Record(record) => record.fields.first().cloned(),
            _ => None,
        })
        .filter_map(|v| match v {
            Value::I64(id) => Some(EndpointId::new(id)),
            _ => None,
        })
        .collect();
    if ids.is_empty() {
        return Ok(0);
    }
    refresh(conn, &ids).await
}

/// Refresh endpoints that have a rank row but no scope row for a domain they
/// still carry links in. The v24 split makes this a repair path, not only a
/// first-build one.
///
/// Keyset-chunked (2026-12-12 DB optimization T2): the old shape was one
/// `SCAN link_state` join over the whole table on every populated open.
/// Now endpoint ids page over the `link_state_scope` index
/// (`(endpoint_id, state, purged)`) and the anti-join runs per chunk, so
/// each statement is bounded; the missing set is identical (union over
/// chunks), and the refresh still happens once at the end.
async fn repair_missing_scopes(conn: &mut impl toasty::Executor) -> crate::Result<usize> {
    repair_missing_scopes_paged(conn, SCOPE_REPAIR_PAGE).await
}

const SCOPE_REPAIR_PAGE: usize = 2_000;

pub(crate) async fn repair_missing_scopes_paged(
    conn: &mut impl toasty::Executor,
    page: usize,
) -> crate::Result<usize> {
    debug_assert!(page > 0);
    let mut ids: Vec<EndpointId> = Vec::new();
    let mut after = i64::MIN;
    loop {
        let rows = toasty::sql::query(format!(
            "SELECT DISTINCT endpoint_id FROM link_state \
             WHERE endpoint_id > {after} ORDER BY endpoint_id LIMIT {page}"
        ))
        .exec(conn)
        .await?;
        let window: Vec<i64> = rows
            .iter()
            .filter_map(|row| match row {
                Value::Record(record) => match record.fields.first() {
                    Some(Value::I64(id)) => Some(*id),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let Some(tail) = window.last().copied() else {
            break;
        };
        after = tail;
        let list = window
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let rows = toasty::sql::query(format!(
            "SELECT DISTINCT ls.endpoint_id FROM link_state ls \
             WHERE ls.endpoint_id IN ({list}) \
             AND NOT EXISTS (SELECT 1 FROM endpoint_rank_scope s \
               WHERE s.endpoint_id = ls.endpoint_id AND s.domain = ls.domain)"
        ))
        .exec(conn)
        .await?;
        ids.extend(rows.iter().filter_map(|row| match row {
            Value::Record(record) => match record.fields.first() {
                Some(Value::I64(id)) => Some(EndpointId::new(*id)),
                _ => None,
            },
            _ => None,
        }));
        if window.len() < page {
            break;
        }
    }
    if ids.is_empty() {
        return Ok(0);
    }
    refresh(conn, &ids).await
}

#[cfg(test)]
pub(crate) static FAIL_NEXT_REFRESH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Recompute the stored keys for `endpoint_ids` from their current links.
///
/// The post-commit entry point: the write-behind dirty drain, the resolution
/// path and explicit link movers (rekey/merge) call it for the endpoints they
/// touched. A patch flush never calls it inside its source transaction; the
/// link movers are `merge`'s survivor refresh (rekey rebuilds after the swap).
pub(crate) async fn refresh(
    conn: &mut impl toasty::Executor,
    endpoint_ids: &[EndpointId],
) -> crate::Result<usize> {
    #[cfg(test)]
    if FAIL_NEXT_REFRESH.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(crate::DatabaseError::Generic(
            "injected rank refresh failure".into(),
        ));
    }

    let cutoff = crate::models_toasty::now_epoch()
        - ACTIVE_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed);
    let mut ids: Vec<i64> = endpoint_ids.iter().map(|id| id.get()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(0);
    }
    let id_list = ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");

    let endpoints = load_raw_endpoints(conn, &id_list).await?;
    // The weight comes from the link's PROTOCOL row, joined into the statement
    // that already reads every link for these endpoints: five small
    // discriminator columns cost one indexed lookup per link, where a separate
    // load would re-scan the whole protocols table on every flush window. The
    // deferred `config` JSON is NOT touched — nothing in the formula reads it.
    let mut links: HashMap<i64, Vec<RankLink>> = HashMap::new();
    let mut states: Vec<LinkStateRow> = Vec::new();
    let rows = toasty::sql::query(format!(
        "SELECT ps.endpoint_id, ps.protocol_id, ps.error_kind, \
         ps.latency_real_delay, ps.latency_fast_delay, \
         ps.last_seen_at, ps.last_used_at, ps.speed_bps, ps.traffic_total_up, ps.traffic_total_down, \
         ps.purge_reason, \
         pr.transport_type, pr.security_type, pr.security_sni, pr.security_fp, \
         ps.stab_mask, ps.stab_len, pr.testability, pr.reason_code \
         FROM profile_stats ps LEFT JOIN protocols pr ON pr.id = ps.protocol_id \
         WHERE ps.endpoint_id IN ({id_list})"
    ))
    .exec(conn)
    .await?;
    for row in &rows {
        let Value::Record(record) = row else { continue };
        let field = |i: usize| record.fields.get(i);
        let Some(endpoint_id) = field(0).and_then(as_i64) else {
            continue;
        };
        let protocol_id = field(1).and_then(as_i64).unwrap_or(0);
        // A negative or oversized stored len is a corrupt row: clamp rather
        // than shift by >63 (which is UB-ish in debug) or index a bogus bin.
        // The projection's column order: 0 endpoint, 1 protocol, 2 error_kind,
        // 3 real delay, 4 fast delay, 5 last_seen, 6 speed, 7 traffic up,
        // 8 traffic up, 9 traffic down, 10 purge_reason, 11..14 the protocol
        // discriminators, 15 the ring mask, 16 the ring length, 17 testability,
        // 18 reason.
        let raw_mask = field(15).and_then(as_i64).unwrap_or(0).cast_unsigned();
        let raw_len = u8::try_from(
            field(16)
                .and_then(as_i64)
                .unwrap_or(0)
                .clamp(0, i64::from(STAB_WINDOW)),
        )
        .unwrap_or(0);
        // The two delay columns carry the provenance now: a real delay
        // outranks a fast one of any delay (schema 19).
        let real_delay = field(3)
            .and_then(as_i64)
            .and_then(|d| i32::try_from(d).ok());
        let fast_delay = field(4)
            .and_then(as_i64)
            .and_then(|d| i32::try_from(d).ok());
        let (measured, delay) = match (real_delay, fast_delay) {
            (Some(delay), _) => (Some(true), delay),
            (None, Some(delay)) => (Some(false), delay),
            (None, None) => (None, i32::MAX),
        };
        links.entry(endpoint_id).or_default().push(RankLink {
            protocol_id,
            error_kind: field(2).and_then(as_text).and_then(parse_error_kind),
            measured,
            delay,
            seen_secs: field(5).and_then(as_i64).unwrap_or(0),
            last_used_secs: field(6).and_then(as_i64),
            speed: field(7).and_then(as_i64),
            traffic: field(8).and_then(as_i64).unwrap_or(0)
                + field(9).and_then(as_i64).unwrap_or(0),
            // A NULL column is a live link; any stored spelling is a verdict
            // (the value itself is the page's business, not the rank law's).
            purged: field(10).and_then(as_text).is_some(),
            // A negative or oversized stored len is a corrupt row: clamp rather
            // than shift by >63 (which is UB-ish in debug) or index a bogus bin.
            stab: stab_bin(raw_mask, raw_len),
            proven: stab_proven(raw_mask, raw_len),
            latest_ok: stab_latest_ok(raw_mask, raw_len),
            // A link whose protocol row is absent (the join is LEFT) has no
            // known stack, so it sorts as "worst" — the same value an
            // un-refreshed endpoint carries, never a silent average.
            weight: weight_from_discriminators(
                field(11).and_then(as_text),
                field(12).and_then(as_text),
                field(13).and_then(as_text),
                field(14).and_then(as_text),
            ),
        });

        let testability = leas_linkstate::Testability::from_parts(
            field(17)
                .and_then(as_i64)
                .unwrap_or(2)
                .clamp(0, 2)
                .try_into()
                .unwrap_or(2),
            field(18)
                .and_then(as_i64)
                .and_then(|v| u16::try_from(v).ok()),
        )
        .unwrap_or_else(|_| leas_linkstate::Testability::unknown());
        let measurement = match (real_delay, fast_delay) {
            (Some(delay), _) => Some(leas_linkstate::Measurement::new(
                leas_linkstate::MeasurementKind::Real,
                delay,
            )),
            (None, Some(delay)) => Some(leas_linkstate::Measurement::new(
                leas_linkstate::MeasurementKind::Fast,
                delay,
            )),
            (None, None) => None,
        };
        let failure = field(2)
            .and_then(as_text)
            .and_then(parse_error_kind)
            .map(|kind| {
                let kind = match kind {
                    ProfileErr::Real => leas_linkstate::FailureKind::Real,
                    ProfileErr::Fast => leas_linkstate::FailureKind::Fast,
                    ProfileErr::Name => leas_linkstate::FailureKind::Name,
                };
                leas_linkstate::FailureFact::new(kind, None)
            });
        let protocol = leas_linkstate::ProtocolFacts::new(
            protocol_id,
            testability,
            weight_u64(weight_from_discriminators(
                field(11).and_then(as_text),
                field(12).and_then(as_text),
                field(13).and_then(as_text),
                field(14).and_then(as_text),
            )),
        );
        let endpoint = leas_linkstate::EndpointFacts::new(
            endpoint_id,
            endpoints
                .get(&endpoint_id)
                .is_some_and(|e| e.dns_unresolved),
        );
        let link_facts = leas_linkstate::LinkFacts::new(
            leas_linkstate::LinkKey::new(protocol_id, endpoint_id),
            leas_linkstate::Ring::from_raw(raw_mask, raw_len),
            measurement,
            failure,
            field(10).and_then(as_text).is_some(),
            field(5).and_then(as_i64).unwrap_or(0),
            false,
        );
        let view = leas_linkstate::LinkView::new(&protocol, &endpoint, &link_facts);
        let purged = view.purged();
        let domain = leas_linkstate::LinkDomain::classify(
            purged,
            field(5).and_then(as_i64).unwrap_or(0),
            cutoff,
        )
        .as_u8();
        states.push(LinkStateRow {
            protocol_id,
            endpoint_id,
            state: view.state().as_u8(),
            purged,
            domain,
        });
    }

    let claims = group_claims(conn, Some(&id_list)).await?;
    let mut proven_by: HashMap<i64, bool> = HashMap::new();
    for state in &states {
        if !state.purged && matches!(state.state, 0 | 1) {
            proven_by.insert(state.endpoint_id, true);
        }
    }
    let mut scope_ranks: Vec<(u8, RankRow)> = Vec::new();
    let ranks: Vec<RankRow> = ids
        .iter()
        .filter_map(|id| {
            let endpoint = endpoints.get(id)?;
            let empty: Vec<RankLink> = Vec::new();
            let endpoint_links = links.get(id).unwrap_or(&empty);
            scope_ranks.extend(scope_rows(
                EndpointId::new(*id),
                &endpoint.domain,
                &endpoint.sub_domain,
                &endpoint.addr,
                endpoint.dns_unresolved,
                endpoint_links,
                cutoff,
            ));
            compute_rank_with(
                EndpointId::new(*id),
                &endpoint.domain,
                &endpoint.sub_domain,
                endpoint.addr.clone(),
                endpoint.dns_unresolved,
                endpoint_links,
                claims.get(id).copied().unwrap_or(NO_SEEN),
                Some(proven_by.get(id).copied().unwrap_or(false)),
            )
        })
        .collect();
    let written = write(conn, &ranks).await?;
    toasty::sql::query(format!(
        "DELETE FROM endpoint_rank_scope WHERE endpoint_id IN ({id_list})"
    ))
    .exec(conn)
    .await?;
    write_scopes(conn, &scope_ranks).await?;
    write_link_states(conn, &states).await?;
    Ok(written)
}

/// The endpoint's newest source-membership stamp, keyed by endpoint id.
async fn group_claims(
    conn: &mut impl toasty::Executor,
    id_list: Option<&str>,
) -> crate::Result<HashMap<i64, i64>> {
    let filter = id_list.map_or_else(String::new, |ids| format!(" WHERE endpoint_id IN ({ids})"));
    let rows = toasty::sql::query(format!(
        "SELECT endpoint_id, MAX(last_seen_at) FROM endpoint_groups{filter} GROUP BY endpoint_id"
    ))
    .exec(conn)
    .await?;
    let mut out = HashMap::new();
    for row in &rows {
        if let Value::Record(record) = row
            && let (Some(Value::I64(id)), Some(Value::I64(seen))) =
                (record.fields.first(), record.fields.get(1))
        {
            out.insert(*id, *seen);
        }
    }
    Ok(out)
}

async fn proven_endpoints(
    conn: &mut impl toasty::Executor,
    id_list: Option<&str>,
) -> crate::Result<HashMap<i64, bool>> {
    let filter = id_list.map_or_else(String::new, |ids| format!(" AND endpoint_id IN ({ids})"));
    let rows = toasty::sql::query(format!(
        "SELECT DISTINCT endpoint_id FROM link_state \
         WHERE purged = 0 AND state IN (0, 1){filter}"
    ))
    .exec(conn)
    .await?;
    Ok(rows
        .iter()
        .filter_map(|row| match row {
            Value::Record(record) => match record.fields.first() {
                Some(Value::I64(id)) => Some((*id, true)),
                _ => None,
            },
            _ => None,
        })
        .collect())
}

async fn load_raw_endpoints(
    conn: &mut impl toasty::Executor,
    id_list: &str,
) -> crate::Result<HashMap<i64, RawEndpoint>> {
    // The DNS band's input is "has a resolved address", which is a question
    // for `endpoint_ip`, not for the endpoint row — one correlated EXISTS in
    // the statement that already reads the ids, so the refresh stays a single
    // round trip.
    let rows = toasty::sql::query(format!(
        "SELECT e.id, e.domain, e.sub_domain, \
         (SELECT min(ip.ip_key) FROM endpoint_ip ip WHERE ip.endpoint_id = e.id), \
         EXISTS (SELECT 1 FROM endpoint_ip ip WHERE ip.endpoint_id = e.id) \
         FROM endpoints e WHERE e.id IN ({id_list})"
    ))
    .exec(conn)
    .await?;
    let mut out = HashMap::new();
    for row in &rows {
        let Value::Record(record) = row else { continue };
        let field = |i: usize| record.fields.get(i);
        let Some(id) = field(0).and_then(as_i64) else {
            continue;
        };
        let domain = field(1).and_then(as_text).unwrap_or_default().to_owned();
        let sub_domain = field(2).and_then(as_text).unwrap_or_default().to_owned();
        // `min(ip_key)` plus the one law: an unordered `LIMIT 1` made the
        // stored key planner-dependent (issue 124).
        let min_key = match field(3) {
            Some(Value::Bytes(bytes)) => Some(bytes.as_slice()),
            _ => None,
        };
        let addr = rank_addr(&domain, min_key);
        let has_address = field(4).and_then(as_i64).unwrap_or(0) != 0;
        out.insert(
            id,
            RawEndpoint {
                dns_unresolved: !domain.is_empty() && !has_address,
                domain,
                sub_domain,
                addr,
            },
        );
    }
    Ok(out)
}

const fn as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::I64(n) => Some(*n),
        _ => None,
    }
}

fn as_blob(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::Bytes(b) => Some(b.clone()),
        _ => None,
    }
}

fn as_text(value: &Value) -> Option<&str> {
    match value {
        Value::String(s) => Some(s),
        _ => None,
    }
}

fn parse_error_kind(text: &str) -> Option<ProfileErr> {
    match text {
        "real" => Some(ProfileErr::Real),
        "fast" => Some(ProfileErr::Fast),
        "name" => Some(ProfileErr::Name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    // ── stability ring (spec §5.1) ──────────────────────────────────────

    /// The quantizer table, pinned at every boundary. Written as
    /// (successes, len) → bin so a threshold edit shows up here, not as a
    /// subtle page reorder.
    #[test]
    fn stab_bin_maps_every_boundary_to_its_bin() {
        let at = |s: u32, len: u8| stab_bin((1u64 << s) - 1, len);
        // full window (len 16): each rate band's floor
        assert_eq!(at(16, 16), 0, "100%");
        assert_eq!(at(15, 16), 1, "93.75%");
        assert_eq!(at(13, 16), 2, "81.25%");
        assert_eq!(at(12, 16), 2, "75%");
        assert_eq!(at(11, 16), 3, "68.75%");
        assert_eq!(at(10, 16), 3, "62.5%");
        assert_eq!(at(9, 16), 4, "56.25%");
        assert_eq!(at(8, 16), 4, "50%");
        assert_eq!(at(7, 16), 5, "43.75%");
        assert_eq!(at(5, 16), 5, "31.25%");
        assert_eq!(at(4, 16), 6, "25%");
        assert_eq!(at(2, 16), 7, "12.5%");
        assert_eq!(at(0, 16), 7, "0%");
        // Just below each threshold
        assert_eq!(at(14, 16), 1, "87.5% -> bin 1 (>= 85)");
    }

    #[test]
    fn warm_up_and_empty_are_neutral_never_best_or_worst() {
        for len in 0..STAB_WARMUP {
            for s in 0..=len {
                assert_eq!(
                    stab_bin((1u64 << s) - 1, len),
                    STAB_NEUTRAL,
                    "{s}/{len} is warm-up"
                );
            }
        }
        assert_eq!(stab_bin(0, 0), STAB_NEUTRAL);
        assert_eq!(
            stab_bin((1u64 << STAB_WARMUP) - 1, STAB_WARMUP),
            0,
            "the first trusted sample of an all-success window is best"
        );
    }

    #[test]
    fn stab_bin_is_monotonic_in_successes_at_every_length() {
        // Lower bin = better, so more successes can only ever give a bin that
        // is <= the previous one — never worse.
        for len in STAB_WARMUP..=STAB_WINDOW {
            let mut prev = 7u8;
            for s in 0..=len {
                let b = stab_bin((1u64 << s) - 1, len);
                assert!(b <= prev, "{s}/{len}: {b} > {prev} (non-monotonic)");
                prev = b;
            }
            assert_eq!(prev, 0, "an all-success window of len {len} is best");
            assert_eq!(
                stab_bin(0, len),
                7,
                "an all-failure window of len {len} is worst"
            );
        }
    }

    #[test]
    fn append_fills_above_the_window_then_evicts_the_oldest() {
        // Filling: every bit keeps its index, the newest is the top bit.
        let (mask, len) = append_sample(0, 0, true);
        assert_eq!((mask, len), (0b1, 1), "first success is bit 0");
        let (mask, len) = append_sample(mask, len, false);
        assert_eq!((mask, len), (0b01, 2), "a failure lands at bit 1");
        let (mask, len) = append_sample(mask, len, true);
        assert_eq!((mask, len), (0b101, 3), "…and the next success at bit 2");

        // Eviction: after a full window, the oldest leaves and the new enters.
        let mut mask = 0u64;
        let mut len = 0u8;
        for _ in 0..STAB_WINDOW {
            (mask, len) = append_sample(mask, len, true);
        }
        assert_eq!(len, STAB_WINDOW);
        assert_eq!(mask, u64::MAX >> (64 - STAB_WINDOW), "full window of ones");
        let (mask, len) = append_sample(mask, len, false);
        assert_eq!(len, STAB_WINDOW, "length stays at the window");
        assert_eq!(
            stab_successes(mask, len),
            u32::from(STAB_WINDOW) - 1,
            "the oldest success left the window"
        );
    }

    #[test]
    fn bits_above_len_are_always_zero_and_successes_match() {
        // An arbitrary interleaved op sequence; the invariant checked at each
        // step, which is what makes `count_ones()` the success count.
        let ops = [
            true, true, false, true, false, false, true, true, true, false,
        ];
        let mut mask = 0u64;
        let mut len = 0u8;
        let mut track = std::collections::VecDeque::new();
        for _ in 0..3 {
            for &ok in &ops {
                (mask, len) = append_sample(mask, len, ok);
                track.push_back(ok);
                if track.len() > usize::from(STAB_WINDOW) {
                    track.pop_front();
                }
                let shifted_out: u64 = mask >> len;
                assert_eq!(shifted_out, 0, "bits [{len}, 64) must be zero");
                assert_eq!(
                    u32::try_from(track.iter().filter(|o| **o).count()).unwrap(),
                    stab_successes(mask, len),
                    "count_ones() must equal the live success count"
                );
            }
        }
    }

    #[test]
    fn proven_is_any_success_left_in_the_window() {
        assert!(!stab_proven(0, 0), "never sampled");
        assert!(!stab_proven(0, STAB_WINDOW), "a full window of failures");
        assert!(stab_proven(0b1000, 4), "one success anywhere");
        // One success ages out of a full window after 16 failures.
        let mut mask = 0u64;
        let mut len = 0u8;
        (mask, len) = append_sample(mask, len, true);
        for _ in 0..STAB_WINDOW {
            (mask, len) = append_sample(mask, len, false);
        }
        assert!(!stab_proven(mask, len), "the last success left the window");
    }

    const fn link(protocol_id: i64, measured: Option<bool>, delay: i32, seen: i64) -> RankLink {
        RankLink {
            protocol_id,
            measured,
            delay,
            error_kind: None,
            seen_secs: seen,
            last_used_secs: None,
            speed: None,
            traffic: 0,
            purged: false,
            stab: STAB_NEUTRAL,
            proven: false,
            latest_ok: None,
            weight: ZERO_WEIGHT,
        }
    }

    /// A weight with a known packing, so a test can reason about the negated
    /// term without depending on any particular cell value.
    const fn weight(security: u16) -> ConfigWeight {
        ConfigWeight {
            security,
            mimicry: 0,
            sec_cost: 0,
            transport_cost: 0,
        }
    }

    #[test]
    fn alive_is_the_representatives_newest_real_sample() {
        let mut live = link(1, Some(true), 40, 10);
        live.latest_ok = Some(true);
        let row = compute_rank(
            EndpointId::new(7),
            "example.com",
            "",
            Vec::new(),
            false,
            &[live],
        )
        .expect("rank");
        assert!(row.alive, "a successful newest sample is Alive");

        let mut failed = link(1, Some(true), 40, 10);
        failed.latest_ok = Some(false);
        let row = compute_rank(
            EndpointId::new(7),
            "example.com",
            "",
            Vec::new(),
            false,
            &[failed],
        )
        .expect("rank");
        assert!(!row.alive, "a failed newest sample is not Alive");

        // A positive-evidence failure never samples the ring, so the ring can
        // still report the earlier success while the row's Real cell says
        // `[real]`. The marker must win the band, or a fully failing endpoint
        // sorts between working servers.
        let mut errored = link(1, Some(true), 40, 10);
        errored.latest_ok = Some(true);
        errored.error_kind = Some(ProfileErr::Real);
        let row = compute_rank(
            EndpointId::new(7),
            "example.com",
            "",
            Vec::new(),
            false,
            &[errored],
        )
        .expect("rank");
        assert!(!row.alive, "a failure marker is not Alive");

        let mut purged = link(1, Some(true), 40, 10);
        purged.latest_ok = Some(true);
        purged.purged = true;
        let row = compute_rank(
            EndpointId::new(7),
            "example.com",
            "",
            Vec::new(),
            false,
            &[purged],
        )
        .expect("rank");
        assert!(!row.alive, "a purge verdict retires the Alive fact");
    }

    #[test]
    fn streak_counts_only_trailing_successes() {
        // Newest at the top: 1,1,1,0,1,1 (oldest → newest) — the trailing run
        // stops at the zero, so the streak is 2.
        assert_eq!(stab_streak(0b11_0111, 6), 2);
        assert_eq!(stab_streak(0b1111, 4), 4);
        assert_eq!(stab_streak(0b0111, 4), 0);
        assert_eq!(stab_streak(0, 0), 0);
    }

    #[test]
    fn a_higher_weight_outranks_within_a_bin() {
        // The bin is the delay bucket and comes FIRST (db-rewamp D11), so the
        // weight decides only WITHIN a bin: two links in the same bin, the
        // heavier stack leads.
        let mut heavy = link(1, Some(true), 900, 10);
        heavy.weight = weight(10);
        let mut light = link(2, Some(true), 940, 10);
        light.weight = weight(2);
        assert_eq!(
            heavy.key(false).0,
            light.key(false).0,
            "same bin (≥1000? no: both <1000)"
        );
        assert!(
            heavy.key(false) < light.key(false),
            "the heavier stack leads inside one bin"
        );
        // The bin still dominates the weight: a slow REAL (worse bin) never
        // leads a fast REAL whatever its weight.
        let fast = link(3, Some(true), 40, 10);
        let mut slow_heavy = link(4, Some(true), 900, 10);
        slow_heavy.weight = weight(10);
        assert!(
            fast.key(false) < slow_heavy.key(false),
            "40ms bin 0 leads 900ms bin 4"
        );
        // …and a measured success never leads a failed link.
        let mut failed = link(4, Some(true), 900, 10);
        failed.error_kind = Some(ProfileErr::Real);
        assert!(
            fast.key(false) < failed.key(false),
            "success leads a failed link"
        );
    }

    #[test]
    fn equal_weights_fall_through_to_latency_recency_and_id() {
        let fast = link(1, Some(false), 30, 100);
        let slow = link(2, Some(false), 300, 100);
        assert!(
            fast.key(false) < slow.key(false),
            "weight ties, latency decides"
        );
        let newer = link(3, Some(false), 30, 200);
        assert!(
            newer.key(false) < fast.key(false),
            "weight and latency tie, the newer link leads"
        );
        let lower_id = link(0, Some(false), 30, 200);
        assert!(
            lower_id.key(false) < newer.key(false),
            "protocol id is the last tiebreak"
        );
    }

    /// A DNS endpoint with a FAST-measured link beside a sibling holding a
    /// real-success ring IS proven.
    ///
    /// The case the 2026-10-22 correction opened: the fast probe is a TCP
    /// handshake to the endpoint's address, so a successful one is PROOF the
    /// host is dialable — the same proof a real measurement gives, for the
    /// question "can this endpoint be dialled?". The sibling's real-success
    /// ring then supplies the working-pool evidence. An endpoint that was
    /// never measured at all keeps the exclusion (its name may not resolve).
    ///
    /// The alternative — narrowing `measured_any` to REAL measurements only —
    /// would leave a dialable endpoint out of the working pool because the
    /// evidence happened to be a handshake rather than a tunnel. The band law
    /// takes the same view: a fast-measured link keeps the FAST band, not the
    /// DNS band.
    #[test]
    fn a_fast_measured_dns_link_admits_its_proven_sibling() {
        // A fast-measured link: the transport came up, so the name resolved.
        let mut fast = link(1, Some(false), 30, 10);
        fast.proven = false;
        // A sibling whose ring holds a real success.
        let mut real = link(2, None, 0, 10);
        real.proven = true;
        let row = compute_rank(
            EndpointId::new(7),
            "h.example",
            "",
            Vec::new(),
            // The endpoint's address set is empty — the probe never persisted
            // the resolution.
            true,
            &[fast, real],
        )
        .expect("rank");
        assert_eq!(
            row.rank.proven, 1,
            "a dialable endpoint whose sibling worked IS in the working pool"
        );
    }

    /// A DNS endpoint with NO measurement at all keeps the exclusion: its name
    /// may not resolve, so it is not in the working pool.
    #[test]
    fn an_unmeasured_dns_endpoint_is_not_proven() {
        let mut real = link(2, None, 0, 10);
        real.proven = true;
        let row = compute_rank(
            EndpointId::new(7),
            "h.example",
            "",
            Vec::new(),
            true,
            &[real],
        )
        .expect("rank");
        assert_eq!(
            row.rank.proven, 0,
            "an endpoint with no measurement may not resolve at all: it stays out"
        );
    }

    #[test]
    fn the_stored_weight_is_the_representative_links_own() {
        let mut weak = link(1, Some(true), 10, 5);
        weak.weight = weight(2);
        let mut strong = link(2, Some(true), 10, 5);
        strong.weight = weight(10);
        let row = compute_rank(
            EndpointId::new(7),
            "h.example",
            "",
            Vec::new(),
            false,
            &[weak, strong],
        )
        .expect("rank");
        assert_eq!(
            row.weight,
            weight(10),
            "the stored weight must describe the SAME link the tier came from"
        );
    }

    #[test]
    fn stability_outranks_weight_inside_a_bin() {
        // Same bin, same weight: the more stable link leads. This is the whole
        // point of the term — a reliable plain stack beats a flaky heavier one.
        let mut stable = link(1, Some(true), 300, 10);
        stable.stab = 0;
        let mut flaky = link(2, Some(true), 300, 10);
        flaky.stab = 6;
        assert!(
            stable.key(false) < flaky.key(false),
            "inside one bin, stability leads"
        );
        // …and it outranks the WEIGHT, which used to lead inside a bin.
        let mut stable_light = link(3, Some(true), 300, 10);
        stable_light.stab = 1;
        stable_light.weight = weight(2);
        let mut flaky_heavy = link(4, Some(true), 300, 10);
        flaky_heavy.stab = 5;
        flaky_heavy.weight = weight(10);
        assert!(
            stable_light.key(false) < flaky_heavy.key(false),
            "a stable light stack leads a flaky heavy one — stability > weight"
        );
        // The bin still dominates both.
        let fast_flaky = link(5, Some(true), 40, 10);
        assert!(
            fast_flaky.key(false) < stable_light.key(false),
            "a faster bin leads whatever the stability"
        );
    }

    #[test]
    fn a_proven_sibling_keeps_the_endpoint_proven_at_a_worse_bin() {
        // The representative is the untested sibling (bin 12 < 13): the failed
        // proven link does NOT represent the endpoint, yet the endpoint must
        // stay proven — that is `rank_proven`'s entire job.
        let mut proven_failed = link(1, None, 0, 100);
        proven_failed.error_kind = Some(ProfileErr::Real);
        proven_failed.proven = true;
        let untested = link(2, None, 0, 100);
        let row = compute_rank(
            EndpointId::new(9),
            "h.example",
            "",
            Vec::new(),
            false,
            &[proven_failed, untested],
        )
        .expect("rank");
        assert_eq!(
            row.rank.bin, 12,
            "the untested sibling is the representative"
        );
        assert_eq!(
            row.rank.proven, 1,
            "but a live proven sibling keeps it proven"
        );
        assert_eq!(
            row.rank.stab,
            i64::from(STAB_NEUTRAL),
            "the stored stab is the REPRESENTATIVE's"
        );
    }

    #[test]
    fn a_purged_link_never_makes_an_endpoint_proven() {
        let mut purged = link(1, None, 0, 100);
        purged.proven = true;
        purged.purged = true;
        let row = compute_rank(
            EndpointId::new(9),
            "h.example",
            "",
            Vec::new(),
            false,
            &[purged],
        )
        .expect("rank");
        assert_eq!(row.rank.proven, 0, "a verdict retired the link's evidence");
    }

    #[test]
    fn the_stored_stab_is_the_representatives_own() {
        let mut weak = link(1, Some(true), 300, 10);
        weak.stab = 5;
        let mut strong = link(2, Some(true), 300, 10);
        strong.stab = 0;
        let row = compute_rank(
            EndpointId::new(7),
            "h.example",
            "",
            Vec::new(),
            false,
            &[weak, strong],
        )
        .expect("rank");
        assert_eq!(
            row.rank.stab, 0,
            "the stored stab must describe the link the key picked"
        );
    }

    /// The link-level ring feeds the law: a full window of successes is bin 0,
    /// a full window of failures is 7, a partial window is neutral.
    #[test]
    fn the_ring_flows_into_the_link_key() {
        use crate::models_toasty::{Latency, ProfileStats, TrafficStats};
        let mk = |mask: i64, len: i64| {
            let l = ProfileStats {
                protocol_id: crate::models_toasty::ProtocolId::new(1),
                endpoint_id: crate::models_toasty::EndpointId::new(1),
                last_used_at: None,
                last_seen_at: 0,
                latency: Latency::real_with_ip(10, None),
                speed_bps: None,
                error: None,
                purge_reason: None,
                stab_mask: mask,
                stab_len: len,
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
            let k = RankLink::new(&l, ZERO_WEIGHT);
            (k.stab, k.proven, k.key(false))
        };
        let (stab, proven, _) = mk((1 << 16) - 1, 16);
        assert_eq!((stab, proven), (0, true), "a full window of successes");
        let (stab, proven, _) = mk(0, 16);
        assert_eq!((stab, proven), (7, false), "a full window of failures");
        let (stab, proven, _) = mk(1, 1);
        assert_eq!(
            (stab, proven),
            (STAB_NEUTRAL, true),
            "the seed: one success, no reliability estimate, proven"
        );
        let (stab, proven, _) = mk(0, 0);
        assert_eq!((stab, proven), (STAB_NEUTRAL, false), "never sampled");
        // A corrupt stored len must not panic or shift past 63.
        let (stab, _, _) = mk(0, 99);
        assert_eq!(stab, 7, "clamped len is a full failure window");
    }

    #[test]
    fn a_missing_protocol_yields_the_zero_weight_not_a_mid_band() {
        assert_eq!(
            weight_from_discriminators(None, None, None, None),
            ZERO_WEIGHT,
            "an unknown stack must sort as worst, not as an unexamined average"
        );
        assert_eq!(
            weight_from_discriminators(Some("tcp"), Some("not-a-security"), None, None),
            ZERO_WEIGHT,
            "an unparseable spelling is a schema drift, not a guess"
        );
    }

    /// The transports whose DATABASE label differs from their wire spelling.
    /// `toasty`'s embed derive writes `snake_case` idents, so these two rows used
    /// to parse as `Err` on the refresh path and persist a ZERO weight while
    /// every typed path computed a real one — the stored page order then
    /// disagreed with the panel. Pinned here so the label set cannot drift.
    #[test]
    fn toasty_storage_labels_for_multiword_transports_parse() {
        for (label, wire) in [("http_upgrade", "httpupgrade"), ("x_http", "xhttp")] {
            assert_eq!(
                TransportType::from_db_label(label).map(TransportType::as_str),
                Some(wire),
                "{label} is what toasty writes"
            );
            assert_eq!(
                label.parse::<TransportType>().ok(),
                None,
                "FromStr is the WIRE parser and must keep rejecting the storage label"
            );
        }
    }

    /// The invariant the page actually depends on: the RAW-column read and the
    /// TYPED read must produce the SAME weight for every transport.
    ///
    /// This is the revert-proof. A test that merely checks "the `x_http` weight
    /// differs from the `tcp` weight" passes under the bug too, because a ZERO
    /// weight also differs — it proves nothing. Comparing against the typed
    /// path's own answer is the only form that goes red when the raw reader
    /// stops understanding a label.
    #[test]
    fn the_raw_column_read_agrees_with_the_typed_read_for_every_transport() {
        for (label, wire) in [
            ("tcp", TransportType::Tcp),
            ("ws", TransportType::Ws),
            ("grpc", TransportType::Grpc),
            ("http", TransportType::Http),
            ("quic", TransportType::Quic),
            ("kcp", TransportType::Kcp),
            ("http_upgrade", TransportType::HttpUpgrade),
            ("x_http", TransportType::XHttp),
        ] {
            for security in ["none", "tls", "reality"] {
                let typed = weight_of(wire, security.parse::<SecurityType>().unwrap(), None, None);
                let raw = weight_from_discriminators(Some(label), Some(security), None, None);
                assert_eq!(
                    raw, typed,
                    "{label}+{security}: the stored label must read as the same weight \
                     the typed protocol does, or the SQL page order and the panel \
                     disagree"
                );
                assert_ne!(
                    raw, ZERO_WEIGHT,
                    "{label}+{security} must not collapse to the zero pack"
                );
            }
        }
    }

    #[test]
    fn purged_links_sink_below_every_live_tier_including_dns() {
        let mut purged = link(1, Some(true), 5, 100);
        purged.purged = true;
        assert_eq!(purged.key(false).0, 16, "purged is its own band");
        assert_eq!(purged.key(true).0, 16, "and it outranks the DNS collapse");
        // Below a fast/real error band: a purged real-ok link must not lead.
        let fast_err = RankLink {
            error_kind: Some(ProfileErr::Fast),
            ..link(2, None, 0, 1)
        };
        assert!(fast_err.key(false) < purged.key(false));
    }

    #[test]
    fn newest_seen_is_the_claim_maximum() {
        let mut purged = link(1, Some(false), 10, 9_000);
        purged.purged = true;
        let links = [link(2, None, 0, 100), purged];
        let rank = compute_rank(
            EndpointId::new(1),
            "h.example",
            "",
            Vec::new(),
            false,
            &links,
        )
        .expect("rank");
        assert_eq!(
            rank.rank.newest_seen, 9_000,
            "D10 includes a purged link's recency in the claim"
        );
        assert_eq!(
            rank.rank.bin, 12,
            "the live untested link is the representative"
        );

        let all_purged = [purged];
        let rank = compute_rank(
            EndpointId::new(1),
            "h.example",
            "",
            Vec::new(),
            false,
            &all_purged,
        )
        .expect("rank");
        assert_eq!(
            rank.rank.newest_seen, 9_000,
            "an all-purged endpoint still reports the claim; bin 16 is its band"
        );
        assert_eq!(rank.rank.bin, 16);

        let mut used = link(2, None, 0, 100);
        used.last_used_secs = Some(500);
        let rank = compute_rank(
            EndpointId::new(1),
            "h.example",
            "",
            Vec::new(),
            false,
            &[used],
        )
        .expect("rank");
        assert_eq!(
            rank.rank.newest_seen, 500,
            "a connect stamps the claim even without a new measurement"
        );

        let rank = compute_rank_with(
            EndpointId::new(1),
            "h.example",
            "",
            Vec::new(),
            false,
            &[link(2, None, 0, 100)],
            700,
            None,
        )
        .expect("rank");
        assert_eq!(
            rank.rank.newest_seen, 700,
            "a fresh source membership is part of the claim"
        );
    }

    // ── last-good-delay bin law (spec `2026-10-20-stab-alive-design` D2) ──

    /// Every D2 row: (measured, delay, error kind, per-link proven) → bin.
    /// The failed real probe keeps the link's stored delay; the err band only
    /// claims links with no real success in their ring.
    #[rstest]
    #[case::no_error_real_is_its_delay_bin(Some(true), 40, None, false, false, 0)]
    #[case::no_error_fast_is_its_delay_bin(Some(false), 300, None, false, false, 6 + 3)]
    #[case::no_error_untested_is_twelve(None, i32::MAX, None, false, false, 12)]
    #[case::real_err_never_succeeded_is_thirteen(
        None,
        i32::MAX,
        Some(ProfileErr::Real),
        false,
        false,
        13
    )]
    #[case::real_err_short_failure_ring_is_thirteen(
        Some(false),
        300,
        Some(ProfileErr::Real),
        false,
        false,
        13
    )]
    #[case::real_err_full_dead_window_is_thirteen(
        Some(true),
        40,
        Some(ProfileErr::Real),
        false,
        false,
        13
    )]
    #[case::real_err_proven_no_latency_is_thirteen(
        None,
        i32::MAX,
        Some(ProfileErr::Real),
        true,
        false,
        13
    )]
    #[case::real_err_proven_keeps_its_real_delay(
        Some(true),
        40,
        Some(ProfileErr::Real),
        true,
        false,
        0
    )]
    #[case::real_err_proven_fast_latency_uses_stored_latency(Some(false), 300, Some(ProfileErr::Real), true, false, 6 + 3)]
    #[case::name_err_without_success_is_thirteen(
        None,
        i32::MAX,
        Some(ProfileErr::Name),
        false,
        false,
        13
    )]
    #[case::fast_err_with_latency_unchanged(
        Some(true),
        40,
        Some(ProfileErr::Fast),
        false,
        false,
        14
    )]
    #[case::fast_err_without_latency_unchanged(
        None,
        i32::MAX,
        Some(ProfileErr::Fast),
        false,
        false,
        14
    )]
    #[case::purged_is_sixteen(Some(true), 40, None, true, true, 16)]
    #[case::dns_unresolved_and_unmeasured_is_fifteen(None, i32::MAX, None, true, true, 15)]
    #[case::dns_unresolved_but_measured_keeps_its_real_bin(Some(true), 40, None, true, false, 0)]
    #[case::dns_unresolved_but_measured_fast_keeps_its_fast_bin(
        Some(false),
        40,
        None,
        true,
        false,
        6
    )]
    fn the_bin_law_keeps_a_known_good_delay_alive(
        #[case] measured: Option<bool>,
        #[case] delay: i32,
        #[case] error_kind: Option<ProfileErr>,
        #[case] proven: bool,
        #[case] dns_unresolved: bool,
        #[case] expected: u8,
    ) {
        let mut l = link(1, measured, delay, 10);
        l.error_kind = error_kind;
        l.proven = proven;
        l.purged = expected == 16;
        assert_eq!(l.bin(dns_unresolved), expected);
    }

    /// A MEASURED link is never in the DNS band (15) — the band is below
    /// every real-error band (13), so filing a working server there sorts it
    /// BELOW the failures. That is the ordering law inverted, and it is what
    /// the 2026-10-22 report saw.
    ///
    /// The fact that makes it possible: the probe dials the DNS NAME and lets
    /// the OS resolve it, WITHOUT persisting the resolution — so a DNS endpoint
    /// the probe reached has an empty address set AND a measurement.
    #[test]
    fn a_measured_dns_link_ranks_above_a_real_error() {
        let mut working = link(1, Some(true), 40, 10);
        working.proven = true;
        // The endpoint's address set is empty (the probe never persisted the
        // resolution) — but the link WAS measured.
        let working_bin = working.bin(true);
        let mut failed = link(2, Some(true), 40, 10);
        failed.error_kind = Some(ProfileErr::Real);
        failed.proven = false;
        let failed_bin = failed.bin(false);
        assert!(
            working_bin < failed_bin,
            "a working server must rank above a real error: {working_bin} vs {failed_bin}"
        );
        assert!(
            working_bin <= 5,
            "a measured real delay is in the real bands 0..=5: {working_bin}"
        );
    }

    #[rstest]
    #[case::empty_ring(0, 0, None)]
    #[case::newest_success_below_window(0b011, 2, Some(true))]
    #[case::newest_failure_below_window(0b001, 2, Some(false))]
    #[case::newest_success_at_window(u64::MAX, STAB_WINDOW, Some(true))]
    #[case::newest_failure_at_window(u64::MAX ^ (1 << 15), STAB_WINDOW, Some(false))]
    fn stab_latest_ok_reads_the_top_live_bit(
        #[case] mask: u64,
        #[case] len: u8,
        #[case] expected: Option<bool>,
    ) {
        assert_eq!(stab_latest_ok(mask, len), expected);
    }

    #[test]
    fn a_live_sibling_represents_over_a_ghost() {
        // The ghost: once the fastest link (40 ms), now failing — its key
        // (bin 0, stab 7) would beat the live sibling's (bin 2, stab 0) under
        // a pure min-key, and the endpoint row would show the dead link.
        let mut ghost = link(1, Some(true), 40, 10);
        ghost.error_kind = Some(ProfileErr::Real);
        ghost.stab = 7;
        ghost.proven = true;
        ghost.latest_ok = Some(false);
        let mut live = link(2, Some(true), 300, 10);
        live.stab = 0;
        live.proven = true;
        live.latest_ok = Some(true);
        let row = compute_rank(
            EndpointId::new(7),
            "h.example",
            "",
            Vec::new(),
            false,
            &[ghost, live],
        )
        .expect("rank");
        assert_eq!(
            row.rank.bin, 3,
            "the live sibling's bin is the endpoint's bin"
        );
        assert_eq!(
            row.rank.stab, 0,
            "the stored stab describes the live sibling"
        );
    }

    #[test]
    fn an_errored_link_is_not_alive_even_with_a_success_ring() {
        // The reported shape: every probe failed with a positive-evidence
        // error (the origin answered 5xx), so no failure sampled the ring and
        // the last good sample survives. The link still represents (the
        // live-first rule reads the ring), but the endpoint must not claim
        // Alive and so must not keep band 0.
        let mut errored = link(1, Some(true), 40, 20);
        errored.error_kind = Some(ProfileErr::Real);
        errored.stab = 0;
        errored.proven = true;
        errored.latest_ok = Some(true);
        let row = compute_rank(
            EndpointId::new(7),
            "h.example",
            "",
            Vec::new(),
            false,
            &[errored],
        )
        .expect("rank");
        assert!(!row.alive, "a failure marker is not Alive");
        assert_eq!(row.rank.bin, 0, "the bin law still keeps its delay band");
        let band = leas_linkstate::rank::band(row.rank.newest_seen, 0, 0, row.alive);
        assert_eq!(band, 1, "the row sorts in the Active band, not Alive");
    }

    #[test]
    fn a_purged_link_never_enters_the_live_representative_subset() {
        // The purged link's ring froze at purge time; its newest bit is still
        // a success. It must not represent over the failing live-band sibling.
        let mut purged = link(1, Some(true), 40, 10);
        purged.purged = true;
        purged.proven = true;
        purged.latest_ok = Some(true);
        let mut failing = link(2, Some(true), 300, 10);
        failing.error_kind = Some(ProfileErr::Real);
        failing.proven = false;
        failing.latest_ok = Some(false);
        let row = compute_rank(
            EndpointId::new(7),
            "h.example",
            "",
            Vec::new(),
            false,
            &[purged, failing],
        )
        .expect("rank");
        assert_eq!(
            row.rank.bin, 13,
            "the failing sibling represents, not the purged link"
        );
    }

    #[tokio::test]
    #[allow(
        clippy::items_after_statements,
        reason = "fixture items are scoped next to the discriminating case that needs them"
    )]
    async fn test_dirty_rank_set_tracks_and_drains() {
        let db = crate::Database::in_memory().await.expect("db");
        let eid1 = EndpointId::new(101);
        let eid2 = EndpointId::new(102);

        assert_eq!(db.dirty_rank_count(), 0);
        db.mark_endpoint_ranks_dirty(&[eid1, eid2]);
        assert_eq!(db.dirty_rank_count(), 2);

        let drained = db.drain_dirty_ranks().await.expect("drain");
        assert_eq!(drained, 0); // No links exist in empty in-memory DB
        assert_eq!(db.dirty_rank_count(), 0);

        // Discriminating case: a REAL link whose stored key would be stale
        // without the drain. Seed endpoint+link, then mark dirty WITHOUT a
        // refresh and drain — the drain must create the endpoint_rank row.
        use crate::models_toasty::{
            Endpoint, HostType, Latency, ProfileStats, Protocol, Security, TrafficStats, Transport,
        };
        use leas_proto::proto_spec::{ProtocolKind, SecurityType, TransportType};
        {
            let mut conn = db.connection().await.expect("conn");
            toasty::create!(Endpoint {
                created_at: 0,
                id: EndpointId::new(201),
                domain: Endpoint::derive_domain("dirty.example", HostType::Dns).0,
                sub_domain: Endpoint::derive_domain("dirty.example", HostType::Dns).1,
                port: 443,
                ports: Vec::<u16>::new(),
            })
            .exec(&mut conn)
            .await
            .expect("endpoint");
            toasty::create!(Protocol {
                testability: 2,
                reason_code: None,
                created_at: 0,
                id: ProtocolId::new(201),
                sig: 201,
                proto_kind: ProtocolKind::Vless,
                transport: Transport {
                    r#type: TransportType::Tcp,
                },
                security: Security {
                    r#type: SecurityType::None,
                    sni: None,
                    fp: None,
                    insecure: None,
                },
                config: toasty::Deferred::from(crate::codec::Bin(
                    leas_proto::proto_spec::ProtocolConfig::Vless(
                        leas_proto::proto_spec::VlessConfig {
                            uuid: "00000000-0000-0000-0000-000000000000".to_string().into(),
                            uuid_origin: None,
                            security: leas_proto::proto_spec::common::SecurityConfig::default(),
                            transport: leas_proto::proto_spec::common::TransportConfig::Tcp,
                            encryption: None,
                            flow: None,
                            path: None,
                            splice: None,
                            remarks: None,
                            mux: None,
                        },
                    ),
                )),
            })
            .exec(&mut conn)
            .await
            .expect("protocol");
            toasty::create!(ProfileStats {
                created_at: 0,
                updated_at: 0,
                protocol_id: ProtocolId::new(201),
                endpoint_id: EndpointId::new(201),
                last_seen_at: 1,
                stab_mask: 0,
                stab_len: 0,
                traffic: TrafficStats {
                    today_up: 0,
                    today_down: 0,
                    total_up: 0,
                    total_down: 0,
                },
                latency: Latency::default(),
            })
            .exec(&mut conn)
            .await
            .expect("link");
        }
        // No rank row exists yet — the write path that seeded the link did
        // NOT refresh (this is the MVCC deferred-refresh shape).
        let rows = toasty::sql::query("SELECT COUNT(*) FROM endpoint_rank WHERE endpoint_id = 201")
            .exec(&mut db.connection().await.expect("conn"))
            .await
            .expect("count");
        assert_eq!(
            rows.first().and_then(|v| match v {
                toasty::stmt::Value::Record(f) => f.first().cloned(),
                other => Some(other.clone()),
            }),
            Some(toasty::stmt::Value::I64(0)),
            "no rank row before the drain"
        );

        db.mark_endpoint_ranks_dirty(&[EndpointId::new(201)]);
        let drained = db.drain_dirty_ranks().await.expect("drain");
        assert_eq!(drained, 1, "the dirty endpoint was refreshed");
        let rows = toasty::sql::query("SELECT COUNT(*) FROM endpoint_rank WHERE endpoint_id = 201")
            .exec(&mut db.connection().await.expect("conn"))
            .await
            .expect("count");
        assert_eq!(
            rows.first().and_then(|v| match v {
                toasty::stmt::Value::Record(f) => f.first().cloned(),
                other => Some(other.clone()),
            }),
            Some(toasty::stmt::Value::I64(1)),
            "the drain created the rank row"
        );
        // A second drain is a no-op — the set is empty.
        let drained = db.drain_dirty_ranks().await.expect("second drain");
        assert_eq!(drained, 0, "second drain has nothing to do");
    }

    #[tokio::test]
    async fn protocol_weights_projects_only_referenced_protocols_with_typed_oracle() {
        use crate::models_toasty::{
            Endpoint, HostType, Latency, Security, TrafficStats, Transport,
        };
        use leas_proto::proto_spec::common::TransportConfig;
        use leas_proto::proto_spec::{
            ProtocolConfig, ProtocolKind, SecurityConfig, SecurityType, TransportType, VlessConfig,
        };

        fn protocol(
            id: i64,
            transport: TransportType,
            security: SecurityType,
            sni: Option<&str>,
            fp: Option<&str>,
        ) -> Protocol {
            Protocol {
                testability: 0,
                reason_code: None,
                id: ProtocolId::new(id),
                sig: id,
                proto_kind: ProtocolKind::Vless,
                transport: Transport { r#type: transport },
                security: Security {
                    r#type: security,
                    sni: sni.map(ToString::to_string),
                    fp: fp.map(ToString::to_string),
                    insecure: None,
                },
                config: toasty::Deferred::from(crate::codec::Bin(ProtocolConfig::Vless(
                    VlessConfig {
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
                    },
                ))),
                created_at: 0,
                links: toasty::Deferred::default(),
            }
        }

        let db = crate::Database::in_memory().await.expect("db");
        let (domain, sub_domain) = Endpoint::derive_domain("h.example", HostType::Dns);
        db.upsert_endpoint(&Endpoint {
            id: EndpointId::new(1),
            domain,
            sub_domain,
            port: 443,
            ports: Vec::new(),
            last_source: None,
            manual_protocol_override: None,
            resolved_at: None,
            created_at: 0,
            links: toasty::Deferred::default(),
            group_links: toasty::Deferred::default(),
        })
        .await
        .expect("endpoint");
        let referenced = protocol(
            1,
            TransportType::XHttp,
            SecurityType::Tls,
            Some("sni.example"),
            Some("chrome"),
        );
        let unreferenced = protocol(2, TransportType::Tcp, SecurityType::None, None, None);
        let expected = weight_of_protocol(&referenced);
        db.upsert_protocol(&referenced)
            .await
            .expect("referenced protocol");
        db.upsert_protocol(&unreferenced)
            .await
            .expect("unreferenced protocol");
        db.upsert_link(&ProfileStats {
            protocol_id: ProtocolId::new(1),
            endpoint_id: EndpointId::new(1),
            last_used_at: None,
            last_seen_at: 1,
            latency: Latency::default(),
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
        })
        .await
        .expect("link");

        let mut conn = db.connection().await.expect("conn");
        let weights = protocol_weights(&mut conn).await.expect("weights");
        assert_eq!(
            weights.len(),
            1,
            "unreferenced protocols must not be materialized for startup weights"
        );
        assert_eq!(weights.get(&ProtocolId::new(1)), Some(&expected));
        assert!(!weights.contains_key(&ProtocolId::new(2)));
    }

    #[tokio::test]
    async fn protocol_weights_for_chunks_ids_and_missing_stays_zero_weight() {
        let db = crate::Database::in_memory().await.expect("db");
        let mut conn = db.connection().await.expect("conn");
        let values = (1000..=1400)
            .map(|id| {
                format!(
                    "({id}, {id}, 'vless', 'x_http', 'tls', 'sni.example', 'chrome', NULL, X'00', 0, 0, NULL)"
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        toasty::sql::statement(format!(
            "INSERT INTO protocols (id, sig, proto_kind, transport_type, security_type, \
             security_sni, security_fp, security_insecure, config, created_at, testability, \
             reason_code) VALUES {values}"
        ))
        .exec(&mut conn)
        .await
        .expect("protocols");

        let ids: Vec<ProtocolId> = (1000..=1400).map(ProtocolId::new).collect();
        let weights = protocol_weights_for(&mut conn, &ids)
            .await
            .expect("weights");
        assert_eq!(weights.len(), 401, "all ids across the chunk boundary");
        let expected = weight_from_discriminators(
            Some("x_http"),
            Some("tls"),
            Some("sni.example"),
            Some("chrome"),
        );
        assert!(weights.values().all(|weight| *weight == expected));
        assert_eq!(
            weights
                .get(&ProtocolId::new(999_999))
                .copied()
                .unwrap_or(ZERO_WEIGHT),
            ZERO_WEIGHT,
            "a missing protocol falls back to worst-case weight"
        );
        assert!(
            protocol_weights_for(&mut conn, &[])
                .await
                .expect("empty")
                .is_empty(),
            "empty id list performs no protocol read"
        );
    }
}
