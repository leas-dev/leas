//! Special maintenance commands.
//!
//! - [`spawn_compact`]: merge endpoints that are PROVABLY the same server.
//!   The pair criterion (see `leas_db::merge` for the law): same port, a
//!   shared `protocol_id`, AND an `endpoint_ip` overlap. `protocol_id` is
//!   host-independent, so it only NARROWS — the address overlap is what
//!   identifies the server. Applies directly (the user's explicit choice);
//!   the actions-log report is the only audit trail.
//! - [`spawn_dns_retry`]: mass re-resolution of every DNS endpoint whose
//!   address set is empty, force-bypassing the TTL. Purgatory included.
//!
//! Both run OFF the UI task — a whole-table scan plus the merges would freeze
//! input/render inline (the reason `ProfilesRowsReady` and `RetentionPurged`
//! exist) — and report through `CoreEvent::CompactFinished` /
//! `CoreEvent::DnsRetryTargets`. Progress renders on the same surfaces the
//! batch pipeline drives (status bar + Actions-Log bars) via the shared
//! `MaintMeters` in `AppState::maint_progress`: `scan` while the table walk
//! runs, then `name` (DNS lookups) and `comp` (merges).

use crate::state::AppState;
use leas_db::models::{EndpointId, EndpointRow, LinkDomain, Protocol, ProtocolId};
use leas_db::profiles_query::PageSort;
use leas_proto::proto_spec::common::TransportConfig;
use leas_proto::proto_spec::{ProtocolConfig, SecurityType};
use smallvec::SmallVec;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

/// How many rows one scan page loads. The scan walks the WHOLE table; a
/// smaller page bounds the transient full-row page while the distilled rows
/// stay compact.
const SCAN_PAGE_SIZE: usize = 1_000;

/// Merge passes over the table: one pass collapses whole connected
/// components, so a chain of aliases (A≈B, B≈C) converges in one run; the
/// bound only caps pathological growth.
const MAX_PASSES: usize = 5;

/// Walk the whole table once, page by page, handing each OWNED page to
/// `sink`. The scan meter's `total` is known after the first page (the
/// filtered total); `done` counts rows read.
///
/// A caller that needs only a distilled subset hands rows to the sink as they
/// arrive instead of collecting the page — `load_all_rows` below keeps the
/// whole table for the merge planner, while the DNS retry filters page by page
/// (holding all 80k+ rows for its whole lookup wait measured ~197 MB live).
struct AllRowsScan<'a> {
    db: &'a Arc<leas_db::Database>,
    load: crate::ops::profiles::ProfilesLoad,
    scan: Option<&'a crate::types::PhaseMeters>,
    offset: usize,
    finished: bool,
}

impl<'a> AllRowsScan<'a> {
    async fn new(
        db: &'a Arc<leas_db::Database>,
        purgatory_ttl_secs: i64,
        error_ttl_hours: Option<i64>,
        scan: Option<&'a crate::types::PhaseMeters>,
    ) -> Result<Self, leas_db::DatabaseError> {
        let load = crate::ops::profiles::ProfilesLoad {
            // The command walks the WHOLE table regardless of the tab's view or
            // the user's search — unfiltered by definition.
            view: LinkDomain::All,
            purgatory_ttl_secs,
            error_ttl_hours,
            search: None,
            sort: PageSort::Test,
            ascending: true,
            offset: 0,
            limit: SCAN_PAGE_SIZE,
            group_id: None,
            state: leas_linkstate::StateMask::ALL,
        };
        // The error-TTL sweep runs ONCE per walk, not once per page (issue 127):
        // a page loop over an 80k table repeated the two scans 16 times, and a
        // maintenance scan renders nothing the sweep protects.
        crate::ops::profiles::clear_expired_errors(db, load.error_ttl_hours).await;
        Ok(Self {
            db,
            load,
            scan,
            offset: 0,
            finished: false,
        })
    }

    async fn next_page(&mut self) -> Result<Option<Vec<EndpointRow>>, leas_db::DatabaseError> {
        if self.finished {
            return Ok(None);
        }
        self.load.offset = self.offset;
        let (page, meta) =
            crate::ops::profiles::load_profiles_page_only(self.db, &self.load).await?;
        let count = page.len();
        if count == 0 {
            self.finished = true;
            return Ok(None);
        }
        if let Some(scan) = self.scan {
            scan.total.store(meta.total as u32, Ordering::Relaxed);
            scan.done
                .store((self.offset + count) as u32, Ordering::Relaxed);
        }
        self.offset += count;
        if self.offset >= meta.total as usize {
            self.finished = true;
        }
        Ok(Some(page))
    }
}

async fn walk_all_rows<F>(
    db: &Arc<leas_db::Database>,
    purgatory_ttl_secs: i64,
    error_ttl_hours: Option<i64>,
    scan: Option<&crate::types::PhaseMeters>,
    mut sink: F,
) -> Result<(), leas_db::DatabaseError>
where
    F: FnMut(Vec<EndpointRow>),
{
    let mut scan = AllRowsScan::new(db, purgatory_ttl_secs, error_ttl_hours, scan).await?;
    while let Some(page) = scan.next_page().await? {
        sink(page);
    }
    Ok(())
}

/// The merge planner's distilled row: only the fields the pair/component
/// criteria and wire-identity derivation need, never the full DB models.
struct CompactRow {
    id: EndpointId,
    is_dns: bool,
    port: u16,
    host: String,
    resolved_ips: Vec<std::net::IpAddr>,
    protocol_ids: Vec<i64>,
    /// Loaded configs already present in a scan row (normally none; the page
    /// projection defers protocol configs). Kept so the planner never drops a
    /// config the scan already paid to decode.
    loaded_protocols: Option<Vec<(i64, Protocol)>>,
}

fn compact_row_from_endpoint_row(row: EndpointRow) -> CompactRow {
    let EndpointRow {
        endpoint,
        links,
        protocols,
        resolved_ips,
        ..
    } = row;
    let loaded_protocols: Vec<(i64, Protocol)> = protocols
        .into_iter()
        .filter(|(_, p)| !p.config.is_unloaded())
        .map(|(id, p)| (id.get(), p))
        .collect();
    CompactRow {
        id: endpoint.id,
        is_dns: endpoint.is_dns(),
        port: endpoint.port,
        host: endpoint.display_host(&resolved_ips),
        resolved_ips,
        protocol_ids: links.iter().map(|l| l.protocol_id.get()).collect(),
        loaded_protocols: (!loaded_protocols.is_empty()).then_some(loaded_protocols),
    }
}

/// The minimal identity facts retained for a row that actually overlaps
/// another candidate. The scan page itself is dropped after each page, so the
/// planner never holds the whole table's hosts/addresses/link lists.
#[derive(Clone)]
struct CandidateRow {
    is_dns: bool,
    host: String,
    loaded_protocols: Option<Vec<(i64, Protocol)>>,
}

impl CandidateRow {
    fn from_compact(row: CompactRow) -> Self {
        Self {
            is_dns: row.is_dns,
            host: row.host,
            loaded_protocols: row.loaded_protocols,
        }
    }
}

/// Incremental union-find over scanned rows. It indexes only
/// `(protocol_id, port, ip)` addresses; a row's full fields are discarded after
/// its page unless it becomes a collision candidate (or the in-memory test
/// fixture already carries loaded configs).
struct ComponentPlanner<'a> {
    db: &'a Arc<leas_db::Database>,
    live_endpoint: Option<i64>,
    parent: Vec<usize>,
    ids: Vec<EndpointId>,
    is_dns: Vec<bool>,
    index_by_id: HashMap<EndpointId, usize>,
    groups: HashMap<(i64, u16, std::net::IpAddr), SmallVec<[usize; 1]>>,
    candidates: HashMap<EndpointId, CandidateRow>,
    identities: HashMap<(EndpointId, i64), Option<WireId>>,
}

impl<'a> ComponentPlanner<'a> {
    fn new(db: &'a Arc<leas_db::Database>, live_endpoint: Option<i64>) -> Self {
        Self {
            db,
            live_endpoint,
            parent: Vec::new(),
            ids: Vec::new(),
            is_dns: Vec::new(),
            index_by_id: HashMap::new(),
            groups: HashMap::new(),
            candidates: HashMap::new(),
            identities: HashMap::new(),
        }
    }

    fn intern(&mut self, id: EndpointId, is_dns: bool) -> usize {
        if let Some(&idx) = self.index_by_id.get(&id) {
            return idx;
        }
        let idx = self.ids.len();
        self.ids.push(id);
        self.is_dns.push(is_dns);
        self.parent.push(idx);
        self.index_by_id.insert(id, idx);
        idx
    }

    fn find(&mut self, mut idx: usize) -> usize {
        while self.parent[idx] != idx {
            self.parent[idx] = self.parent[self.parent[idx]];
            idx = self.parent[idx];
        }
        idx
    }

    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[rb.max(ra)] = ra.min(rb);
        }
    }

    async fn candidate_for(&mut self, idx: usize) -> Option<CandidateRow> {
        let id = self.ids[idx];
        if let Some(candidate) = self.candidates.get(&id) {
            return Some(candidate.clone());
        }
        let row = self
            .db
            .load_page_rows(&[id], LinkDomain::All)
            .await
            .ok()?
            .into_iter()
            .next()?;
        let candidate = CandidateRow::from_compact(compact_row_from_endpoint_row(row));
        self.candidates.insert(id, candidate.clone());
        Some(candidate)
    }

    async fn identity_for(
        &mut self,
        idx: usize,
        pid: i64,
        configs: &mut HashMap<i64, Option<Arc<Protocol>>>,
    ) -> Option<WireId> {
        let id = self.ids[idx];
        if let Some(identity) = self.identities.get(&(id, pid)) {
            return identity.clone();
        }
        let Some(candidate) = self.candidate_for(idx).await else {
            self.identities.insert((id, pid), None);
            return None;
        };
        let db = self.db;
        let identity = wire_identity_candidate(db, &candidate, pid, configs).await;
        self.identities.insert((id, pid), identity.clone());
        identity
    }

    async fn add_row(
        &mut self,
        row: CompactRow,
        configs: &mut HashMap<i64, Option<Arc<Protocol>>>,
    ) {
        if row.resolved_ips.is_empty() || row.protocol_ids.is_empty() {
            return;
        }
        let CompactRow {
            id,
            is_dns,
            port,
            host,
            resolved_ips,
            mut protocol_ids,
            loaded_protocols,
        } = row;
        protocol_ids.sort_unstable();
        protocol_ids.dedup();
        let idx = self.intern(id, is_dns);
        let candidate = CandidateRow {
            is_dns,
            host,
            loaded_protocols,
        };
        let load_candidate = candidate.loaded_protocols.is_some();
        for pid in protocol_ids {
            let mut has_prior = false;
            for ip in &resolved_ips {
                if self
                    .groups
                    .get(&(pid, port, *ip))
                    .is_some_and(|members| members.iter().any(|&member| member != idx))
                {
                    has_prior = true;
                    break;
                }
            }
            let current_identity = if has_prior {
                let identity = wire_identity_candidate(self.db, &candidate, pid, configs).await;
                self.identities.insert((id, pid), identity.clone());
                identity
            } else {
                None
            };
            for ip in &resolved_ips {
                let prior: SmallVec<[usize; 1]> = self
                    .groups
                    .get(&(pid, port, *ip))
                    .cloned()
                    .unwrap_or_default();
                for prior_idx in prior {
                    if prior_idx == idx {
                        continue;
                    }
                    if current_identity.is_some() {
                        let prior_identity = self.identity_for(prior_idx, pid, configs).await;
                        if current_identity == prior_identity {
                            self.union(idx, prior_idx);
                        }
                    }
                }
                let members = self.groups.entry((pid, port, *ip)).or_default();
                if !members.contains(&idx) {
                    members.push(idx);
                }
            }
        }
        if load_candidate {
            self.candidates.insert(id, candidate);
        }
    }

    fn finish(self) -> Plan {
        let n = self.ids.len();
        let mut counts = vec![0u32; n];
        for idx in 0..n {
            let mut root = idx;
            while self.parent[root] != root {
                root = self.parent[root];
            }
            counts[root] += 1;
        }
        let mut by_root: HashMap<usize, Vec<usize>> = HashMap::new();
        for (root, &count) in counts.iter().enumerate() {
            if count >= 2 {
                by_root.insert(root, Vec::with_capacity(count as usize));
            }
        }
        for idx in 0..n {
            let mut root = idx;
            while self.parent[root] != root {
                root = self.parent[root];
            }
            if let Some(members) = by_root.get_mut(&root) {
                members.push(idx);
            }
        }
        let mut plan = Plan {
            components: Vec::new(),
            skipped_live: Vec::new(),
        };
        for members in by_root.values() {
            let mut survivor = members[0];
            for &m in &members[1..] {
                let picked = leas_db::merge::pick_survivor(
                    self.ids[survivor],
                    self.is_dns[survivor],
                    self.ids[m],
                    self.is_dns[m],
                );
                if picked == leas_db::merge::Survivor::Right {
                    survivor = m;
                }
            }
            let mut absorbed = Vec::new();
            for &m in members.iter().filter(|&&m| m != survivor) {
                let id = self.ids[m];
                if Some(id.get()) == self.live_endpoint {
                    plan.skipped_live.push(id);
                } else {
                    absorbed.push(id);
                }
            }
            if !absorbed.is_empty() {
                plan.components.push(Component {
                    survivor: self.ids[survivor],
                    absorbed,
                });
            }
        }
        plan
    }
}

/// The active protocol's SNI for a row, for the resolve dispatch.
fn row_sni(row: &EndpointRow) -> Option<String> {
    let host = row.endpoint.dns_name();
    row.active_protocol()
        .and_then(|(_, p)| crate::ops::enrich::extract_sni(p, &host))
}

/// One merge the planner decided on: everything in `absorbed` collapses into
/// `survivor`.
struct Component {
    survivor: EndpointId,
    absorbed: Vec<EndpointId>,
}

/// What one planning pass decided, plus the live rows it refused to touch.
struct Plan {
    components: Vec<Component>,
    /// Endpoints sharing a component with the CONNECTED endpoint: skipped,
    /// reported instead of merged.
    skipped_live: Vec<EndpointId>,
}

/// The name a link puts on the wire for one protocol config (issue 126).
///
/// Two endpoints sharing an address and a protocol are the same SERVER only
/// when the bytes that identify the service match: the TLS SNI (or a plugin's
/// equivalent) and the HTTP `Host`/`:authority`. Both are derived, and both
/// fall back to the endpoint's own name when the config states neither — which
/// is exactly how two co-located vhosts on one CDN address end up looking
/// identical to `(protocol_id, port, ip)` alone.
///
/// - `Nameless`: the dial presents NO name (plain TCP/KCP/QUIC, no TLS): the
///   wire bytes are identical for any endpoint name, so two such rows on one
///   address genuinely are the same service and still merge.
/// - `Named`: equality of BOTH components is required.
/// - `None`: the identity could not be derived (config not loaded, identity
///   incomplete). A pair with an unknown side is NEVER merged — the absorbed
///   row is deleted, so the fail-safe is to leave it alone.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WireId {
    Nameless,
    Named {
        sni: Option<String>,
        host: Option<String>,
    },
}

/// The fallback rule of `leas_native::transport::host_or` (crate-private
/// there): a configured-but-empty Host is unset and every consumer falls back
/// to the endpoint name. Mirrored so the planner compares the value the
/// connection will actually send.
fn host_or<'a>(host: Option<&'a str>, fallback: &'a str) -> &'a str {
    host.filter(|h| !h.is_empty()).unwrap_or(fallback)
}

/// The HTTP `Host`/`:authority` a transport can put on the wire, when the
/// transport carries one at all. `TransportConfig::host()` is `None` both for
/// a pathless transport and for a configured-but-unset Host, so the transport
/// KIND decides whether a name is on the wire.
fn transport_wire_host(config: &ProtocolConfig, endpoint_host: &str) -> Option<String> {
    // A SIP003 plugin puts its `host` (else the endpoint name) on the wire:
    // `obfs` modes in the HTTP head / synthetic-TLS server_name, the
    // v2ray-plugin ws mode as the `Host` header (and SNI). Only the modes the
    // framing implements carry a name; `quic` is refused before any dial
    // (`capability::QUIC_WIRE_UNPINNED`) and an invalid mode is refused too,
    // so neither is a mergeable wire identity.
    if let ProtocolConfig::Ss(c) = config {
        use leas_proto::proto_spec::PluginMode;
        let spec = c.plugin.as_ref()?;
        let name = host_or(spec.host.as_deref(), endpoint_host);
        return match spec.resolved_mode() {
            // `obfs_host_header`: the stated `:port` suffix reaches the head
            // only when it is not 80 (the plugin config, not the dial, owns it).
            PluginMode::Http | PluginMode::Tls => Some(match spec.port {
                Some(port) if port != 80 => format!("{name}:{port}"),
                _ => name.to_string(),
            }),
            PluginMode::Websocket => Some(name.to_string()),
            PluginMode::Quic | PluginMode::Invalid(_) | PluginMode::Unset => None,
        };
    }
    let transport = match config {
        ProtocolConfig::Vless(c) => &c.transport,
        ProtocolConfig::Vmess(c) => &c.transport,
        ProtocolConfig::Trojan(c) => &c.transport,
        _ => return None,
    };
    if matches!(
        transport,
        TransportConfig::Tcp | TransportConfig::Quic | TransportConfig::Kcp(_)
    ) {
        return None;
    }
    Some(host_or(transport.host(), endpoint_host).to_string())
}

/// Derive one link's wire identity, loading the protocol config only for the
/// candidate members the planner is actually comparing.
async fn wire_identity_candidate(
    db: &Arc<leas_db::Database>,
    candidate: &CandidateRow,
    pid: i64,
    configs: &mut HashMap<i64, Option<Arc<Protocol>>>,
) -> Option<WireId> {
    let protocol_id = ProtocolId::new(pid);
    let loaded = match configs.entry(pid) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut().clone(),
        std::collections::hash_map::Entry::Vacant(entry) => {
            let in_row = candidate.loaded_protocols.as_ref().and_then(|loaded| {
                loaded
                    .iter()
                    .find(|(id, _)| *id == pid)
                    .map(|(_, p)| Arc::new(p.clone()))
            });
            // Load only for candidate pairs actually compared.
            let loaded = if in_row.is_some() {
                in_row
            } else {
                crate::state::load_protocol_with_config(db, protocol_id)
                    .await
                    .ok()
                    .flatten()
                    .map(Arc::new)
            };
            entry.insert(loaded).clone()
        }
    };
    let protocol = loaded.as_deref()?;
    if protocol.config.is_unloaded() {
        return None;
    }
    let config = &protocol.config.get().0;
    let endpoint_host = &candidate.host;
    // TLS: the stated SNI, else a DNS endpoint's own name (an IP literal sends
    // no SNI extension). A plugin owns its own rule through the same
    // `extract_sni` owner, and returns nothing when it has no TLS session.
    let tls = protocol.security.r#type != SecurityType::None
        || matches!(config, ProtocolConfig::Ss(c) if c.plugin.is_some())
        // AnyTLS has no plaintext mode: the codec always starts a TLS session
        // and sends `server_name()` (the endpoint hostname when the config
        // states none), while an all-default config stores no TLS block — so
        // the `security` embed cannot be the gate here (issue 126).
        || matches!(config, ProtocolConfig::AnyTls(_));
    let sni = if tls {
        crate::ops::enrich::extract_sni(protocol, endpoint_host)
            .filter(|s| !s.trim().is_empty())
            // Drop only the FALLBACK-to-own-host value: a DNS row presents its
            // own name, an IP literal presents none (no SNI extension). A
            // STATED SNI survives on both, so an IP row with `sni=edge.example`
            // keeps the same wire identity as the DNS row stating it.
            .filter(|s| candidate.is_dns || s != endpoint_host)
    } else {
        None
    };
    let host = transport_wire_host(config, endpoint_host).filter(|h| !h.trim().is_empty());
    if sni.is_none() && host.is_none() {
        Some(WireId::Nameless)
    } else {
        Some(WireId::Named { sni, host })
    }
}

/// Group endpoints by `(protocol_id, port)` — the narrowing half of the pair
/// criterion — and union every overlapping-address pair whose WIRE identity
/// matches (issue 126) into a connected component, so a chain of aliases
/// (A≈B, B≈C) collapses in one run instead of leaving C behind after B was
/// absorbed.
#[cfg(test)]
async fn plan_components(
    db: &Arc<leas_db::Database>,
    rows: Vec<CompactRow>,
    live_endpoint: Option<i64>,
) -> Plan {
    let mut planner = ComponentPlanner::new(db, live_endpoint);
    let mut configs: HashMap<i64, Option<Arc<Protocol>>> = HashMap::new();
    for row in rows {
        planner.add_row(row, &mut configs).await;
    }
    planner.finish()
}

/// Flush the write-behind drivers, then drain everything staged for the
/// absorbed ids.
///
/// No FKs (ADR 0011): a patch flushing after the delete would silently
/// RE-CREATE an orphan `profile_stats` / `endpoint_ip` row, not error. The
/// drain is the anti-resurrection guard, and it covers BOTH specs — `LinkSpec`
/// is keyed `(protocol_id, endpoint_id, group)`, `CountrySpec` by endpoint id.
async fn flush_and_drain(
    link_stage: &Arc<leas_db::WriteBehind<leas_db::LinkSpec>>,
    absorbed_ids: &[i64],
) -> Result<(), leas_db::DatabaseError> {
    link_stage.flush().await?;
    link_stage.discard_where(|k| absorbed_ids.contains(&k.1.get()));
    crate::ops::enrich::discard_country_for(absorbed_ids);
    Ok(())
}

/// Install the maintenance meters and the rate sampler for the run.
fn install_meters(state: &mut AppState) -> Arc<crate::types::MaintMeters> {
    let meters = Arc::new(crate::types::MaintMeters {
        scan: Arc::default(),
        name: Arc::default(),
        comp: Arc::default(),
    });
    state.maint_progress = Some(Arc::clone(&meters));
    spawn_rate_sampler(Arc::clone(&meters));
    meters
}

/// Sample results/s for the ETA display, at most once per second — the same
/// sampling the batch pipeline does for its meters. Stops once the run's
/// active phase completed (or an hour passed).
fn spawn_rate_sampler(meters: Arc<crate::types::MaintMeters>) {
    tokio::spawn(async move {
        let mut prev_name = 0u32;
        let mut prev_comp = 0u32;
        for _ in 0..3600 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let phases = [
                (&meters.name, &mut prev_name),
                (&meters.comp, &mut prev_comp),
            ];
            for (phase, prev) in phases {
                let done = phase.done.load(Ordering::Relaxed);
                let total = phase.total.load(Ordering::Relaxed);
                let was = std::mem::replace(prev, done);
                if total > 0 && done < total {
                    phase
                        .rate_milli
                        .store(done.saturating_sub(was) * 1000, Ordering::Relaxed);
                }
            }
            let complete = |p: &crate::types::PhaseMeters| {
                p.total.load(Ordering::Relaxed) > 0
                    && p.done.load(Ordering::Relaxed) >= p.total.load(Ordering::Relaxed)
            };
            if complete(&meters.name) || complete(&meters.comp) {
                return;
            }
        }
    });
}

/// Merge every provably-duplicate endpoint into its component's survivor.
/// Runs OFF the event loop; reports through `CoreEvent::CompactFinished`.
pub fn spawn_compact(state: &mut AppState) {
    if state.maint_progress.is_some() {
        state.log_trace(
            "info",
            "tui::ops::compact",
            "Maintenance already running — start it again when the bars come down",
        );
        return;
    }
    let db = Arc::clone(&state.db);
    let live_endpoint = state.connected_protocol_id;
    let purgatory_ttl_secs = state.purgatory_ttl_secs;
    let error_ttl_hours = state.config.speed_test.error_ttl_hours;
    let link_stage = Arc::clone(&state.link_stage);
    let tx = state.core_event_tx.clone();
    let meters = install_meters(state);
    let comp = meters.comp.clone();
    let scan = meters.scan.clone();
    tokio::spawn(async move {
        let send = |merged: usize, text: String| {
            if let Some(tx) = &tx {
                let _ = tx.try_send(crate::types::CoreEvent::CompactFinished { merged, text });
            }
        };

        let mut total_merged = 0usize;
        let mut report = String::new();
        let mut skipped_live: Vec<EndpointId> = Vec::new();
        let mut pass_merges;
        for _ in 0..MAX_PASSES {
            let plan = match async {
                let mut rows_scan = AllRowsScan::new(
                    &db,
                    purgatory_ttl_secs,
                    error_ttl_hours,
                    Some(scan.as_ref()),
                )
                .await?;
                let mut planner = ComponentPlanner::new(&db, live_endpoint);
                let mut configs: HashMap<i64, Option<Arc<Protocol>>> = HashMap::new();
                while let Some(page) = rows_scan.next_page().await? {
                    for row in page {
                        if row.resolved_ips.is_empty() {
                            continue;
                        }
                        planner
                            .add_row(compact_row_from_endpoint_row(row), &mut configs)
                            .await;
                    }
                }
                Ok::<Plan, leas_db::DatabaseError>(planner.finish())
            }
            .await
            {
                Ok(plan) => plan,
                Err(e) => {
                    send(0, format!("Compact scan failed: {e}"));
                    return;
                }
            };
            let mut plan = plan;
            if plan.components.is_empty() {
                drop(plan);
                crate::alloc::job_boundary("compact");
                break;
            }

            let absorbed_ids: Vec<i64> = plan
                .components
                .iter()
                .flat_map(|c| c.absorbed.iter().map(|id| id.get()))
                .collect();
            // The Comp bar's denominator: everything THIS pass plans to merge
            // (a failed merge is still consumed work — it counts done).
            comp.total
                .fetch_add(absorbed_ids.len() as u32, Ordering::Relaxed);

            if let Err(e) = flush_and_drain(&link_stage, &absorbed_ids).await {
                send(0, format!("Compact: staging flush failed: {e}"));
                return;
            }

            pass_merges = 0;
            for c in &plan.components {
                for absorbed in &c.absorbed {
                    match db.merge_endpoints(c.survivor, *absorbed).await {
                        Ok(r) => {
                            pass_merges += 1;
                            let _ = writeln!(
                                report,
                                "  {} absorbed into {}: {} link(s) moved, {} collision(s) ({} taken from the absorbed side), {} address(es) added",
                                r.absorbed.get(),
                                r.survivor.get(),
                                r.links_moved,
                                r.links_collided,
                                r.collisions_won_by_absorbed,
                                r.addresses_moved,
                            );
                        }
                        Err(e) => {
                            let _ = writeln!(
                                report,
                                "  merge {} → {} FAILED: {e}",
                                absorbed.get(),
                                c.survivor.get()
                            );
                        }
                    }
                    comp.done.fetch_add(1, Ordering::Relaxed);
                }
            }
            // The live row only ever lands in `skipped_live` — record the
            // refusals from every pass.
            let pass_skipped = std::mem::take(&mut plan.skipped_live);
            skipped_live.extend(pass_skipped);
            total_merged += pass_merges;
            drop(plan);
            crate::alloc::job_boundary("compact");
            if pass_merges == 0 {
                break;
            }
        }

        let mut text = if total_merged == 0 {
            "Compact: no duplicate endpoints found".to_owned()
        } else {
            format!("Compact: {total_merged} endpoint(s) merged\n{report}")
        };
        if !skipped_live.is_empty() {
            let _ = write!(
                text,
                "\n  skipped (connected): {}",
                skipped_live
                    .iter()
                    .map(|id| id.get().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        send(total_merged, text.trim_end().to_owned());
    });
}

/// Re-run the DNS lookup for every endpoint with an empty address set.
///
/// Never-attempted and previously-failed names alike, TTL bypassed, still
/// bounded by `RESOLVE_SEM` (the `Maintenance` trigger). The scan runs OFF
/// the event loop; the handler dispatches the lookups.
///
/// The `Name` bar's denominator is the DISTINCT lookup count: endpoints
/// sharing a host share one query (the waiter fan-out), and unresolvable
/// names each run their own — so the bar completes exactly when the last
/// leader lookup finishes.
pub fn spawn_dns_retry(state: &mut AppState) {
    if state.maint_progress.is_some() {
        state.log_trace(
            "info",
            "tui::ops::compact",
            "Maintenance already running — start it again when the bars come down",
        );
        return;
    }
    let db = Arc::clone(&state.db);
    let purgatory_ttl_secs = state.purgatory_ttl_secs;
    let error_ttl_hours = state.config.speed_test.error_ttl_hours;
    let tx = state.core_event_tx.clone();
    let meters = install_meters(state);
    // ONLY the retry installs the enrich completion meter: a lookup bumping
    // `name.done` must not exist during a Compact run (which would show a
    // dead Name bar).
    crate::ops::enrich::set_resolve_progress(Some(Arc::clone(&meters.name)));
    let scan = meters.scan.clone();
    let name = meters.name.clone();
    tokio::spawn(async move {
        // Filter inside the scan: the retry only needs the (id, host, sni)
        // tuples, and keeping the whole table alive for the lookup wait cost
        // ~197 MB of live heap on the reference feed.
        let mut targets: Vec<(i64, String, Option<String>)> = Vec::new();
        let scanned = walk_all_rows(
            &db,
            purgatory_ttl_secs,
            error_ttl_hours,
            Some(scan.as_ref()),
            |page| {
                for row in page {
                    if row.endpoint.is_dns() && row.resolved_ips.is_empty() {
                        let host = row.endpoint.dns_name();
                        if !host.is_empty() {
                            targets.push((row.endpoint.id.get(), host, row_sni(&row)));
                        }
                    }
                }
            },
        )
        .await;
        if let Err(e) = scanned {
            // A DNS-retry task is ended by `MaintenanceDone`; reporting
            // `CompactFinished` left the scheduler's running task in place
            // and wedged the queue for the session (issue 021).
            tracing::warn!(%e, "DNS retry scan failed");
            if let Some(tx) = &tx {
                let _ = tx.try_send(crate::types::CoreEvent::MaintenanceDone);
            }
            return;
        }
        // Distinct leader lookups = distinct shared-host keys + one per
        // unresolvable name (those bypass the dedup by construction).
        let mut keys: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut solo = 0usize;
        for (_, host, _) in &targets {
            if crate::ops::enrich::is_resolvable_hostname(host) {
                keys.insert(crate::ops::enrich::lookup_key(host));
            } else {
                solo += 1;
            }
        }
        name.total.store((keys.len() + solo) as u32, Relaxed);
        drop(keys);
        crate::alloc::job_boundary("maintenance-dns-retry");
        if let Some(tx) = &tx {
            let _ = tx.try_send(crate::types::CoreEvent::DnsRetryTargets { targets });
        }
        // The terminal marker: the name bar completes when the last leader
        // lookup's task bumps `done`. Bounded, so a lost bump (a panicked or
        // reaped task) cannot strand the bar; the maintenance handler clears
        // the meters and logs on this event.
        for _ in 0..3600 {
            if name.done.load(Relaxed) >= name.total.load(Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if let Some(tx) = &tx {
            let _ = tx.try_send(crate::types::CoreEvent::MaintenanceDone);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::profiles::test_support::test_state;
    use leas_db::models::{
        Endpoint, HostType, Latency, ProfileStats, Protocol, ProtocolId, Security, TrafficStats,
    };
    use std::time::Duration;
    use toasty::Deferred;

    fn vless_row(id: i64) -> Protocol {
        crate::ops::profiles::leas_db_helper::vless_protocol(id)
    }

    fn dns_endpoint_row(id: i64) -> Endpoint {
        Endpoint {
            id: EndpointId::new(id),
            domain: Endpoint::derive_domain("srv.example", HostType::Dns).0,
            sub_domain: Endpoint::derive_domain("srv.example", HostType::Dns).1,
            port: 443,
            ports: Vec::new(),
            last_source: None,
            manual_protocol_override: None,
            resolved_at: Some(0),
            created_at: 0,
            links: Deferred::default(),
            group_links: Deferred::default(),
        }
    }

    fn ip_endpoint_row(id: i64, port: u16, ports: Vec<u16>) -> Endpoint {
        Endpoint {
            id: EndpointId::new(id),
            domain: String::new(),
            sub_domain: String::new(),
            port,
            ports,
            last_source: None,
            manual_protocol_override: None,
            resolved_at: None,
            created_at: 0,
            links: Deferred::default(),
            group_links: Deferred::default(),
        }
    }

    fn link(endpoint_id: i64, protocol_id: i64) -> ProfileStats {
        ProfileStats {
            protocol_id: ProtocolId::new(protocol_id),
            endpoint_id: EndpointId::new(endpoint_id),
            last_used_at: None,
            last_seen_at: 0,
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
            protocol: Deferred::default(),
            endpoint: Deferred::default(),
        }
    }

    async fn endpoint_count(db: &leas_db::Database) -> usize {
        Endpoint::all()
            .exec(&mut db.connection().await.unwrap())
            .await
            .unwrap()
            .len()
    }

    fn log_text(state: &AppState) -> String {
        state
            .log_cache
            .iter()
            .map(|l| l.message.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }

    async fn poll_until(state: &mut AppState, needle: &str) -> String {
        for _ in 0..600 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = state.poll_core_events().await;
            if log_text(state).contains(needle) {
                break;
            }
        }
        log_text(state)
    }

    async fn seed_pair(db: &leas_db::Database, ip_ports: Vec<u16>) {
        db.upsert_endpoint(&dns_endpoint_row(1)).await.unwrap();
        db.upsert_endpoint(&ip_endpoint_row(2, 443, ip_ports))
            .await
            .unwrap();
        db.upsert_protocol(&vless_row(1001)).await.unwrap();
        db.upsert_link(&link(1, 1001)).await.unwrap();
        let mut l2 = link(2, 1001);
        l2.latency = Latency::fast(42);
        db.upsert_link(&l2).await.unwrap();
        let mut conn = db.connection().await.unwrap();
        leas_db::endpoint_ip::insert_literals_bulk(
            &mut conn,
            &[
                (EndpointId::new(1), "1.2.3.4".parse().unwrap()),
                (EndpointId::new(2), "1.2.3.4".parse().unwrap()),
            ],
        )
        .await
        .unwrap();
    }

    /// A DNS row with a VLESS config at one address: the fixture the
    /// wire-identity tests compare. `stated_sni` is the config's own TLS SNI;
    /// when it is `None` the row presents its own name. `loaded = false`
    /// leaves the config deferred, as the compact scan's projection does, so
    /// the planner must load it (and fails safe when the row is absent).
    fn wire_row(
        id: i64,
        pid: i64,
        host: &str,
        stated_sni: Option<&str>,
        config: ProtocolConfig,
        loaded: bool,
    ) -> EndpointRow {
        let mut endpoint = dns_endpoint_row(id);
        let (domain, sub_domain) = Endpoint::derive_domain(host, HostType::Dns);
        endpoint.domain = domain;
        endpoint.sub_domain = sub_domain;
        let mut protocol = vless_row(pid);
        if matches!(&config, ProtocolConfig::Vless(c) if c.security.tls.is_some()) {
            protocol.security = Security {
                r#type: SecurityType::Tls,
                sni: stated_sni.map(Into::into),
                fp: None,
                insecure: None,
            };
        }
        protocol.config = if loaded {
            Deferred::from(leas_db::codec::Bin(config))
        } else {
            Deferred::default()
        };
        let mut protocols = HashMap::new();
        protocols.insert(ProtocolId::new(pid), protocol);
        EndpointRow {
            endpoint,
            links: vec![link(id, pid)],
            protocols,
            resolved_ips: vec!["203.0.113.7".parse().expect("ip")],
            selected_protocol: 0,
            expanded: false,
        }
    }

    fn tls_vless(stated_sni: Option<&str>) -> ProtocolConfig {
        use leas_proto::proto_spec::{SecurityConfig, TlsConfig, VlessConfig, common::TlsOpts};
        let tls = TlsOpts {
            sni: stated_sni.map(Into::into),
            ..Default::default()
        };
        ProtocolConfig::Vless(VlessConfig {
            uuid: "00000000-0000-0000-0000-000000001001".into(),
            uuid_origin: None,
            security: SecurityConfig {
                tls: Some(TlsConfig::Tls(tls)),
                enc: None,
            },
            transport: leas_proto::proto_spec::common::TransportConfig::Tcp,
            encryption: None,
            flow: None,
            path: None,
            splice: None,
            remarks: None,
            mux: None,
        })
    }

    #[tokio::test]
    async fn streaming_planner_merges_rows_added_separately() {
        let state = test_state(vec![]).await;
        let mut planner = ComponentPlanner::new(&state.db, None);
        let mut configs = HashMap::new();
        let rows = [
            wire_row(
                1,
                1001,
                "a.example",
                Some("edge.example"),
                tls_vless(Some("edge.example")),
                true,
            ),
            wire_row(
                2,
                1001,
                "b.example",
                Some("edge.example"),
                tls_vless(Some("edge.example")),
                true,
            ),
        ];
        let mut rows = rows.into_iter().map(compact_row_from_endpoint_row);
        planner
            .add_row(rows.next().expect("row 1"), &mut configs)
            .await;
        planner
            .add_row(rows.next().expect("row 2"), &mut configs)
            .await;
        let plan = planner.finish();
        assert_eq!(plan.components.len(), 1, "separate add batches union");
        assert_eq!(plan.components[0].absorbed, vec![EndpointId::new(2)]);
    }

    #[tokio::test]
    async fn streaming_planner_loads_deferred_candidate_from_db() {
        let state = test_state(vec![]).await;
        let rows = [
            wire_row(
                1,
                1001,
                "a.example",
                Some("edge.example"),
                tls_vless(Some("edge.example")),
                true,
            ),
            wire_row(
                2,
                1001,
                "b.example",
                Some("edge.example"),
                tls_vless(Some("edge.example")),
                true,
            ),
        ];
        for row in &rows {
            let protocol = row.protocols.get(&ProtocolId::new(1001)).expect("protocol");
            state.db.upsert_protocol(protocol).await.expect("protocol");
            state
                .db
                .upsert_endpoint(&row.endpoint)
                .await
                .expect("endpoint");
            state.db.upsert_link(&row.links[0]).await.expect("link");
        }
        let mut planner = ComponentPlanner::new(&state.db, None);
        let mut configs = HashMap::new();
        for row in rows {
            let mut compact = compact_row_from_endpoint_row(row);
            compact.loaded_protocols = None;
            planner.add_row(compact, &mut configs).await;
        }
        let plan = planner.finish();
        assert_eq!(plan.components.len(), 1, "deferred DB candidate unions");
    }

    /// Issue 126: two vhosts behind one CDN address with the same link config
    /// present DIFFERENT SNI (each its own name), so the planner must not
    /// merge — the absorbed row would be deleted.
    #[tokio::test]
    async fn co_located_vhosts_with_distinct_wire_names_never_merge() {
        let state = test_state(vec![]).await;
        let rows = vec![
            wire_row(1, 1001, "a.example", None, tls_vless(None), true),
            wire_row(2, 1001, "b.example", None, tls_vless(None), true),
        ];
        let compact_rows: Vec<CompactRow> = rows
            .into_iter()
            .map(compact_row_from_endpoint_row)
            .collect();
        let plan = plan_components(&state.db, compact_rows, None).await;
        assert!(
            plan.components.is_empty(),
            "distinct SNI must not merge: {:?}",
            plan.components.len()
        );
    }

    /// The same config with a STATED SNI matches on the wire regardless of the
    /// rows' own hostnames: a true duplicate still merges.
    #[tokio::test]
    async fn an_equal_wire_identity_still_merges() {
        let state = test_state(vec![]).await;
        let rows = vec![
            wire_row(
                1,
                1001,
                "a.example",
                Some("edge.example"),
                tls_vless(Some("edge.example")),
                true,
            ),
            wire_row(
                2,
                1001,
                "b.example",
                Some("edge.example"),
                tls_vless(Some("edge.example")),
                true,
            ),
        ];
        let compact_rows: Vec<CompactRow> = rows
            .into_iter()
            .map(compact_row_from_endpoint_row)
            .collect();
        let plan = plan_components(&state.db, compact_rows, None).await;
        assert_eq!(
            plan.components.len(),
            1,
            "an identical wire identity merges"
        );
        assert_eq!(plan.components[0].survivor, EndpointId::new(1));
        assert_eq!(plan.components[0].absorbed, vec![EndpointId::new(2)]);
    }

    /// A plain-TCP, no-TLS link presents no name at all: two rows on one
    /// address that share the config really are the same dial, so they still
    /// merge (`WireId::Nameless`).
    #[tokio::test]
    async fn a_nameless_wire_still_merges_on_one_address() {
        let state = test_state(vec![]).await;
        let nameless = ProtocolConfig::Vless(leas_proto::proto_spec::VlessConfig {
            uuid: "00000000-0000-0000-0000-000000001001".into(),
            uuid_origin: None,
            security: leas_proto::proto_spec::SecurityConfig::default(),
            transport: leas_proto::proto_spec::common::TransportConfig::Tcp,
            encryption: None,
            flow: None,
            path: None,
            splice: None,
            remarks: None,
            mux: None,
        });
        let rows = vec![
            wire_row(1, 1001, "a.example", None, nameless.clone(), true),
            wire_row(2, 1001, "b.example", None, nameless, true),
        ];
        let compact_rows: Vec<CompactRow> = rows
            .into_iter()
            .map(compact_row_from_endpoint_row)
            .collect();
        let plan = plan_components(&state.db, compact_rows, None).await;
        assert_eq!(plan.components.len(), 1, "a nameless dial is one identity");
    }

    /// A config that is not in the database cannot be loaded, so its wire
    /// identity is unknown — and an unknown side is NEVER merged (the absorbed
    /// row would be deleted).
    #[tokio::test]
    async fn a_missing_config_never_merges_the_pair() {
        let state = test_state(vec![]).await;
        // Transport Ws puts a Host on the wire, and the host lives in the
        // config — which this fixture cannot load (pid 4242 is absent).
        let rows = vec![
            wire_row(1, 4242, "a.example", None, tls_vless(None), false),
            wire_row(2, 4242, "b.example", None, tls_vless(None), false),
        ];
        let compact_rows: Vec<CompactRow> = rows
            .into_iter()
            .map(compact_row_from_endpoint_row)
            .collect();
        let plan = plan_components(&state.db, compact_rows, None).await;
        assert!(
            plan.components.is_empty(),
            "an unloadable config must fail safe"
        );
    }

    /// `AnyTLS` has no plaintext mode: even an all-default config (no stored TLS
    /// block) puts the endpoint hostname on the wire as `server_name()`, so two
    /// co-located `AnyTLS` rows with different names are distinct services.
    #[tokio::test]
    async fn anytls_names_are_always_on_the_wire() {
        use leas_proto::proto_spec::{AnyTlsConfig, SecurityConfig};
        let config = ProtocolConfig::AnyTls(AnyTlsConfig {
            password: Some("pw".into()),
            security: SecurityConfig::default(),
            remarks: None,
        });
        let state = test_state(vec![]).await;
        let rows = vec![
            wire_row(1, 1001, "a.example", None, config.clone(), true),
            wire_row(2, 1001, "b.example", None, config, true),
        ];
        let compact_rows: Vec<CompactRow> = rows
            .into_iter()
            .map(compact_row_from_endpoint_row)
            .collect();
        let plan = plan_components(&state.db, compact_rows, None).await;
        assert!(
            plan.components.is_empty(),
            "AnyTLS server_name is the endpoint host"
        );
    }

    /// A SIP003 plugin's `Host` header (ws mode: the `Host` and SNI) falls back
    /// to the endpoint name, so two plugin rows on one address with different
    /// names present different wire identities.
    #[tokio::test]
    async fn a_plugin_host_fallback_is_part_of_the_wire_identity() {
        use leas_proto::proto_spec::ss_plugin::{PluginFamily, PluginMode, PluginSpec};
        use leas_proto::proto_spec::{SecurityConfig, SsConfig};
        let config = ProtocolConfig::Ss(SsConfig {
            method: "aes-128-gcm".into(),
            password: "pw".into(),
            security: SecurityConfig::default(),
            remarks: None,
            plugin: Some(PluginSpec {
                name: "v2ray-plugin".into(),
                family: PluginFamily::V2Ray,
                mode: PluginMode::Websocket,
                host: None,
                port: None,
                path: None,
                tls: leas_proto::proto_spec::ss_plugin::TlsSetting::Unset,
                mux: leas_proto::proto_spec::ss_plugin::MuxSetting::Unset,
                extra: std::collections::BTreeMap::new(),
            }),
        });
        let state = test_state(vec![]).await;
        let rows = vec![
            wire_row(1, 1001, "a.example", None, config.clone(), true),
            wire_row(2, 1001, "b.example", None, config, true),
        ];
        let compact_rows: Vec<CompactRow> = rows
            .into_iter()
            .map(compact_row_from_endpoint_row)
            .collect();
        let plan = plan_components(&state.db, compact_rows, None).await;
        assert!(
            plan.components.is_empty(),
            "the plugin Host falls back to the endpoint name"
        );
    }

    /// An IP literal sends no SNI *fallback*, but a STATED SNI is on the wire
    /// for it too: an IP row stating `edge.example` has the same identity as a
    /// DNS row stating it.
    #[tokio::test]
    async fn a_stated_sni_survives_on_an_ip_literal_row() {
        let state = test_state(vec![]).await;
        let mut ip_row = wire_row(
            2,
            1001,
            "x.example",
            Some("edge.example"),
            tls_vless(Some("edge.example")),
            true,
        );
        ip_row.endpoint = ip_endpoint_row(2, 443, vec![]);
        let rows = vec![
            wire_row(
                1,
                1001,
                "a.example",
                Some("edge.example"),
                tls_vless(Some("edge.example")),
                true,
            ),
            ip_row,
        ];
        let compact_rows: Vec<CompactRow> = rows
            .into_iter()
            .map(compact_row_from_endpoint_row)
            .collect();
        let plan = plan_components(&state.db, compact_rows, None).await;
        assert_eq!(
            plan.components.len(),
            1,
            "a stated SNI is identical on both sides"
        );
    }

    /// End to end on a seeded temp database: the pair collapses into the DNS
    /// survivor, the report lands in the actions log, and the meters come
    /// down with the terminal event.
    #[tokio::test]
    async fn compact_merges_seeded_duplicates_and_reports() {
        let mut state = test_state(vec![]).await;
        seed_pair(&state.db, vec![8443]).await;

        spawn_compact(&mut state);
        assert!(state.maint_progress.is_some(), "meters installed at spawn");
        let text = poll_until(&mut state, "Compact:").await;
        assert_eq!(endpoint_count(&state.db).await, 1, "the pair collapses");
        assert!(
            text.contains("Compact: 1 endpoint(s) merged"),
            "got: {text}"
        );
        assert!(state.maint_progress.is_none(), "meters cleared on terminal");
        let eps: Vec<Endpoint> = Endpoint::all()
            .exec(&mut state.db.connection().await.unwrap())
            .await
            .unwrap();
        assert_eq!(eps[0].ports, vec![443, 8443], "multi-port union");
    }

    /// The negative case that motivated the overlap criterion: a FLEET of
    /// endpoints reusing one credential on one port with DISJOINT address
    /// sets must produce ZERO merges — shared `protocol_id` alone can never
    /// identify a server.
    #[tokio::test]
    async fn compact_never_merges_a_disjoint_fleet() {
        let mut state = test_state(vec![]).await;
        let db = std::sync::Arc::clone(&state.db);
        db.upsert_protocol(&vless_row(1001)).await.unwrap();
        let mut conn = db.connection().await.unwrap();
        for id in 1..=3i64 {
            db.upsert_endpoint(&ip_endpoint_row(id, 443, vec![]))
                .await
                .unwrap();
            db.upsert_link(&link(id, 1001)).await.unwrap();
        }
        leas_db::endpoint_ip::insert_literals_bulk(
            &mut conn,
            &[
                (EndpointId::new(1), "10.0.0.1".parse().unwrap()),
                (EndpointId::new(2), "10.0.0.2".parse().unwrap()),
                (EndpointId::new(3), "10.0.0.3".parse().unwrap()),
            ],
        )
        .await
        .unwrap();
        drop(conn);

        spawn_compact(&mut state);
        let text = poll_until(&mut state, "Compact:").await;
        assert_eq!(endpoint_count(&state.db).await, 3, "disjoint survive");
        assert!(text.contains("no duplicate endpoints found"), "got: {text}");
    }

    /// A chain of aliases (A≈B, B≈C, A≁C) collapses into ONE survivor in a
    /// single run — the connected-component plan, not pairwise iteration.
    #[tokio::test]
    async fn compact_collapses_an_alias_chain() {
        let mut state = test_state(vec![]).await;
        let db = std::sync::Arc::clone(&state.db);
        db.upsert_endpoint(&dns_endpoint_row(1)).await.unwrap();
        db.upsert_endpoint(&ip_endpoint_row(2, 443, vec![]))
            .await
            .unwrap();
        db.upsert_endpoint(&ip_endpoint_row(3, 443, vec![]))
            .await
            .unwrap();
        db.upsert_protocol(&vless_row(1001)).await.unwrap();
        db.upsert_link(&link(1, 1001)).await.unwrap();
        db.upsert_link(&link(2, 1001)).await.unwrap();
        db.upsert_link(&link(3, 1001)).await.unwrap();
        let mut conn = db.connection().await.unwrap();
        leas_db::endpoint_ip::insert_literals_bulk(
            &mut conn,
            &[
                (EndpointId::new(1), "1.1.1.1".parse().unwrap()),
                (EndpointId::new(2), "1.1.1.1".parse().unwrap()),
                (EndpointId::new(2), "2.2.2.2".parse().unwrap()),
                (EndpointId::new(3), "2.2.2.2".parse().unwrap()),
            ],
        )
        .await
        .unwrap();
        drop(conn);

        spawn_compact(&mut state);
        poll_until(&mut state, "Compact:").await;
        assert_eq!(endpoint_count(&state.db).await, 1, "the chain collapses");
        let resolved = db
            .endpoint_resolutions(&[EndpointId::new(1)])
            .await
            .unwrap();
        let mut set: Vec<String> = resolved
            .values()
            .flatten()
            .map(|(ip, _)| ip.to_string())
            .collect();
        set.sort();
        assert_eq!(set, vec!["1.1.1.1", "2.2.2.2"], "both addresses land");
    }

    /// Only DNS endpoints with an EMPTY address set are dispatched; IP
    /// literals and resolved hosts are not. The Name bar's total is the
    /// DISTINCT lookup count, and the run reports completion when it fills.
    #[tokio::test]
    async fn retry_targets_only_unresolved_dns_hosts() {
        let mut state = test_state(vec![]).await;
        let db = std::sync::Arc::clone(&state.db);
        db.upsert_endpoint(&dns_endpoint_row(1)).await.unwrap();
        db.upsert_endpoint(&ip_endpoint_row(2, 443, vec![]))
            .await
            .unwrap();
        let mut resolved = dns_endpoint_row(3);
        resolved.domain = Endpoint::derive_domain("ok.example", HostType::Dns).0;
        db.upsert_endpoint(&resolved).await.unwrap();
        db.upsert_protocol(&vless_row(1001)).await.unwrap();
        db.upsert_link(&link(1, 1001)).await.unwrap();
        db.upsert_link(&link(2, 1001)).await.unwrap();
        db.upsert_link(&link(3, 1001)).await.unwrap();
        let mut conn = db.connection().await.unwrap();
        leas_db::endpoint_ip::insert_literals_bulk(
            &mut conn,
            &[(EndpointId::new(3), "5.6.7.8".parse().unwrap())],
        )
        .await
        .unwrap();
        drop(conn);

        spawn_dns_retry(&mut state);
        let meters = state.maint_progress.clone().expect("meters installed");
        let text = poll_until(&mut state, "DNS retry:").await;
        assert!(
            text.contains("DNS retry: 1 endpoint(s) dispatched"),
            "exactly the one unresolved DNS host dispatched, got: {text}"
        );
        assert_eq!(
            meters.name.total.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        // The completion marker arrives once the (bounded, single) lookup
        // finishes — this is a real resolver round-trip in the temp env
        // (up to the 8 s lookup deadline + the 500 ms poll step), so allow
        // generously rather than race the resolver.
        for _ in 0..1500 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = state.poll_core_events().await;
            if log_text(&state).contains("DNS retry: complete") {
                break;
            }
        }
        assert!(
            log_text(&state).contains("DNS retry: complete"),
            "the terminal event must arrive after the lookup settles"
        );
        assert!(
            state.maint_progress.is_none(),
            "meters come down at completion"
        );
    }

    /// Seed `n` endpoint/link pairs with raw multi-row statements.
    async fn seed(db: &leas_db::Database, n: i64) {
        let mut conn = db.connection().await.expect("connection");
        let mut start = 1i64;
        while start <= n {
            let end = (start + 399).min(n);
            let endpoints = (start..=end)
                .map(|id| format!("({id}, 'h{id}.example', '', 443, '[]', 0)"))
                .collect::<Vec<_>>()
                .join(",");
            toasty::sql::query(format!(
                "INSERT INTO endpoints (id, domain, sub_domain, port, ports, created_at) \
                 VALUES {endpoints}"
            ))
            .exec(&mut conn)
            .await
            .expect("endpoints");
            let links = (start..=end)
                .map(|id| format!("(1001, {id}, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)"))
                .collect::<Vec<_>>()
                .join(",");
            toasty::sql::query(format!(
                "INSERT INTO profile_stats (protocol_id, endpoint_id, last_seen_at, \
                 created_at, updated_at, version, stab_mask, stab_len, traffic_today_up, \
                 traffic_today_down, traffic_total_up, traffic_total_down) VALUES {links}"
            ))
            .exec(&mut conn)
            .await
            .expect("links");
            start = end + 1;
        }
    }

    /// Issue 127: the error-TTL sweep belongs to the WALK, not to each page.
    /// 5001 rows at the 5000-row scan page is two pages; a per-page sweep ran
    /// twice.
    #[tokio::test]
    async fn the_error_sweep_runs_once_per_walk_not_once_per_page() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(
            leas_db::Database::open(dir.path().join("walk.db"))
                .await
                .expect("open"),
        );
        seed(&db, 5001).await;
        db.repair_endpoint_ranks().await.expect("ranks");

        crate::ops::profiles::ERROR_SWEEP_RUNS.store(0, Ordering::Relaxed);
        let mut pages = 0usize;
        walk_all_rows(&db, 0, Some(24), None, |_| pages += 1)
            .await
            .expect("walk");
        assert_eq!(
            pages,
            5001usize.div_ceil(SCAN_PAGE_SIZE),
            "5001 rows at the configured scan page size"
        );
        assert_eq!(
            crate::ops::profiles::ERROR_SWEEP_RUNS.load(Ordering::Relaxed),
            1,
            "the error-TTL sweep ran once for the whole walk"
        );
    }
}
