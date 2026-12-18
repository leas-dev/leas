//! Heartbeat: active-link liveness checks, exit-identity switch policy, and
//! the activation gate on connect.
//!
//! Spec `docs/aegis/specs/2026-12-16-heartbeat-system-design.md` (D1-D19).
//! This module owns the PURE decisions — identity comparison, activation
//! classification, check verdicts, candidate ordering — so each seam can be
//! unit-tested without a tunnel. The actor that drives the loop lives below in
//! the same module once the plumbing exists.
//!
//! Ownership: the exit IDENTITY is the switch currency (D8). An identity is
//! *observed* only when a Real Test recorded that link's exit IP; the inbound
//! address is a prefilter that can order a candidate but never exclude one.

use std::net::IpAddr;
use std::sync::Arc;

use leas_config::SwitchPolicy;
use leas_db::models::ProfileStats;
use leas_linkstate::Ring;

/// The identity destinations see: the exit address's ASN, country and
/// continent. Each field is `None` when the artifact or the answer is missing;
/// a missing field never satisfies a restricted level (D6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    pub asn: Option<u32>,
    pub country: Option<Arc<str>>,
    pub continent: Option<Arc<str>>,
}

impl Identity {
    /// One-line rendering for a decision line: `AS13335/US/NA`, `-/RU/-`.
    #[must_use]
    pub(crate) fn describe(&self) -> String {
        let asn = self
            .asn
            .map_or_else(|| "-".to_string(), |n| format!("AS{n}"));
        let country = self.country.as_deref().unwrap_or("-");
        let continent = self.continent.as_deref().unwrap_or("-");
        format!("{asn}/{country}/{continent}")
    }
}

/// Whether `policy` permits moving from `baseline` to `candidate`.
///
/// A restricted level requires the compared field on BOTH sides: an unknown
/// baseline or an unknown candidate is never "the same" (D6, strict).
#[must_use]
pub(crate) fn policy_permits(
    policy: SwitchPolicy,
    baseline: &Identity,
    candidate: &Identity,
) -> bool {
    match policy {
        SwitchPolicy::Unrestricted => true,
        SwitchPolicy::SameAsn => match (baseline.asn, candidate.asn) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        },
        SwitchPolicy::SameCountry => match (&baseline.country, &candidate.country) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        },
        SwitchPolicy::SameContinent => match (&baseline.continent, &candidate.continent) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        },
    }
}

/// What connecting to a link may do, from STORED state (no network, D10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activation {
    /// The gate is satisfied: connect immediately.
    Ready,
    /// No successful real probe or no observed exit: one Real Test first.
    Verify,
    /// The link carries a purge verdict: never activate.
    Refuse,
}

/// The gate, as a pure table: a purged link is refused, a link whose newest
/// real sample succeeded AND whose exit was observed is ready, everything else
/// needs one Real Test (D10).
#[must_use]
pub(crate) const fn activation_state(
    purged: bool,
    latest_ok: Option<bool>,
    exit_known: bool,
) -> Activation {
    if purged {
        return Activation::Refuse;
    }
    if exit_known && matches!(latest_ok, Some(true)) {
        return Activation::Ready;
    }
    Activation::Verify
}

/// The gate for one stored link.
#[must_use]
pub(crate) fn activation_of(link: &ProfileStats) -> Activation {
    let len = u8::try_from(
        link.stab_len
            .clamp(0, i64::from(leas_db::endpoint_rank::STAB_WINDOW)),
    )
    .unwrap_or(0);
    let ring = Ring::from_raw(link.stab_mask.cast_unsigned(), len);
    activation_state(
        link.purge_reason.is_some(),
        ring.latest_ok(),
        link.latency.ip.is_some(),
    )
}

/// The link's observed exit address, when it has one.
#[must_use]
pub(crate) fn exit_ip(link: &ProfileStats) -> Option<IpAddr> {
    link.latency
        .ip
        .as_deref()
        .and_then(|ip| ip.trim().parse::<IpAddr>().ok())
}

#[cfg(test)]
mod tests {
    use super::{Activation, Identity, activation_state, policy_permits};
    use leas_config::SwitchPolicy;
    use rstest::rstest;

    fn identity(asn: Option<u32>, country: &str, continent: &str) -> Identity {
        Identity {
            asn,
            country: (country != "-").then(|| std::sync::Arc::from(country)),
            continent: (continent != "-").then(|| std::sync::Arc::from(continent)),
        }
    }

    /// Every restricted level requires BOTH sides to carry the field; an
    /// unknown value never compares equal. A regression here switches the user
    /// to an exit the policy forbids.
    #[rstest]
    #[case::asn_equal(SwitchPolicy::SameAsn, Identity{asn:Some(1),country:Some("US".into()),continent:Some("NA".into())}, Identity{asn:Some(1),country:Some("DE".into()),continent:Some("EU".into())}, true)]
    #[case::asn_differs(SwitchPolicy::SameAsn, Identity{asn:Some(1),country:None,continent:None}, Identity{asn:Some(2),country:None,continent:None}, false)]
    #[case::asn_unknown_baseline(SwitchPolicy::SameAsn, Identity{asn:None,country:None,continent:None}, Identity{asn:Some(1),country:None,continent:None}, false)]
    #[case::asn_unknown_candidate(SwitchPolicy::SameAsn, Identity{asn:Some(1),country:None,continent:None}, Identity{asn:None,country:None,continent:None}, false)]
    #[case::country_equal(SwitchPolicy::SameCountry, Identity{asn:None,country:Some("us".into()),continent:None}, Identity{asn:None,country:Some("US".into()),continent:None}, true)]
    #[case::country_differs(SwitchPolicy::SameCountry, Identity{asn:None,country:Some("US".into()),continent:None}, Identity{asn:None,country:Some("DE".into()),continent:None}, false)]
    #[case::country_unknown(SwitchPolicy::SameCountry, Identity{asn:None,country:None,continent:None}, Identity{asn:None,country:None,continent:None}, false)]
    #[case::continent_equal(SwitchPolicy::SameContinent, Identity{asn:None,country:None,continent:Some("EU".into())}, Identity{asn:None,country:None,continent:Some("EU".into())}, true)]
    #[case::continent_differs(SwitchPolicy::SameContinent, Identity{asn:None,country:None,continent:Some("EU".into())}, Identity{asn:None,country:None,continent:Some("NA".into())}, false)]
    #[case::continent_unknown(SwitchPolicy::SameContinent, Identity{asn:None,country:None,continent:None}, Identity{asn:None,country:None,continent:Some("EU".into())}, false)]
    #[case::unrestricted_always(SwitchPolicy::Unrestricted, Identity{asn:None,country:None,continent:None}, Identity{asn:Some(9),country:Some("IR".into()),continent:Some("AS".into())}, true)]
    fn policy_table(
        #[case] policy: SwitchPolicy,
        #[case] baseline: Identity,
        #[case] candidate: Identity,
        #[case] permitted: bool,
    ) {
        assert_eq!(policy_permits(policy, &baseline, &candidate), permitted);
    }

    /// The gate table: purge refuses, ready needs BOTH a successful latest
    /// sample and a known exit, everything else verifies.
    #[rstest]
    #[case::purged_with_exit(true, Some(true), true, Activation::Refuse)]
    #[case::purged_without_exit(true, None, false, Activation::Refuse)]
    #[case::no_samples(false, None, true, Activation::Verify)]
    #[case::latest_failed(false, Some(false), true, Activation::Verify)]
    #[case::no_exit(false, Some(true), false, Activation::Verify)]
    #[case::ready(false, Some(true), true, Activation::Ready)]
    fn activation_table(
        #[case] purged: bool,
        #[case] latest_ok: Option<bool>,
        #[case] exit_known: bool,
        #[case] expected: Activation,
    ) {
        assert_eq!(activation_state(purged, latest_ok, exit_known), expected);
    }

    /// The log line must name every identity field, using `-` for unknowns,
    /// so a refusal can be read without a second lookup.
    #[test]
    fn identity_describe_names_every_field() {
        assert_eq!(
            identity(Some(13335), "US", "NA").describe(),
            "AS13335/US/NA"
        );
        assert_eq!(identity(None, "-", "-").describe(), "-/-/-");
        assert_eq!(identity(None, "RU", "-").describe(), "-/RU/-");
    }
}

// ── Checks ──────────────────────────────────────────────────────────────

use std::time::Duration;

use leas_config::HeartbeatConfig;

/// One check round's tally. `targets == 0` (every configured entry unusable)
/// is NOT "all failed": the loop has nothing to observe and must not act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CheckRound {
    pub targets: usize,
    pub failed: usize,
}

impl CheckRound {
    #[must_use]
    pub(crate) const fn all_failed(self) -> bool {
        self.targets > 0 && self.failed == self.targets
    }
}

/// One target through the live tunnel: ANY complete HTTP response is
/// reachable; a connect/TLS/timeout/SOCKS failure is not (spec D2).
pub(crate) async fn check_target(client: &reqwest::Client, url: &str, timeout: Duration) -> bool {
    client.get(url).timeout(timeout).send().await.is_ok()
}

/// One round: every target concurrently. The client is built once per round so
/// the round costs one TLS provider lookup, not one per target.
#[allow(
    deprecated,
    reason = "ring-only provider is the workspace standard (main.rs install note); 0.23.48 deprecates it only for missing PQ key exchange"
)]
pub(crate) async fn run_check_round(
    urls: &[&str],
    timeout: Duration,
    proxy: Option<&crate::state::ProxyEndpoint>,
) -> CheckRound {
    let targets = urls.len();
    if targets == 0 {
        return CheckRound { targets, failed: 0 };
    }
    // reqwest 0.13 is built with rustls-no-provider: a client build panics
    // without a process provider. Production installs it in `main`, tests do
    // not, so the round installs it idempotently.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let Ok(client) = crate::ops::stream_import::http_client("leas-heartbeat", proxy) else {
        // A client that cannot even be built is a configuration failure; the
        // conservative read is "nothing answered".
        return CheckRound {
            targets,
            failed: targets,
        };
    };
    let mut set = tokio::task::JoinSet::new();
    for url in urls {
        let client = client.clone();
        let url = (*url).to_string();
        set.spawn(async move { check_target(&client, &url, timeout).await });
    }
    let mut failed = 0;
    while let Some(outcome) = set.join_next().await {
        if !matches!(outcome, Ok(true)) {
            failed += 1;
        }
    }
    CheckRound { targets, failed }
}

/// The confirm round's delay (spec: a second full round before any action).
pub(crate) const CONFIRM_DELAY: Duration = Duration::from_secs(5);

// ── Identity observation ────────────────────────────────────────────────

/// The identity the policy needs, or an empty one under Unrestricted (where
/// no identity is read, and an mmdb download would be pure cost).
async fn identity_for(
    policy: leas_config::SwitchPolicy,
    ip: IpAddr,
    geo: Option<&leas_geoip::GeoIp>,
    asn: Option<&leas_geoip::AsnDb>,
) -> Identity {
    if policy.is_restricted() {
        observe_identity(ip, geo, asn).await
    } else {
        Identity::default()
    }
}

/// Compute the identity of one EXIT address from the mmdb artifacts.
///
/// Missing artifacts/answers leave fields `None`; the policy then refuses a
/// restricted level (D6) and the log line says which part was missing.
pub(crate) async fn observe_identity(
    ip: IpAddr,
    geo: Option<&leas_geoip::GeoIp>,
    asn: Option<&leas_geoip::AsnDb>,
) -> Identity {
    let mut identity = Identity::default();
    if let Some(geo) = geo {
        match geo.location_by_ip(ip).await {
            Ok(Some(location)) => identity.country = Some(location.country),
            Ok(None) => {}
            Err(e) => tracing::debug!(target: "tui::ops::heartbeat", %e, "country lookup failed"),
        }
        match geo.continent_by_ip(ip).await {
            Ok(code) => identity.continent = code,
            Err(e) => tracing::debug!(target: "tui::ops::heartbeat", %e, "continent lookup failed"),
        }
    }
    if let Some(asn) = asn {
        match asn.asn_by_ip(ip).await {
            Ok(Some(found)) => identity.asn = Some(found.number),
            Ok(None) => {}
            Err(e) => tracing::debug!(target: "tui::ops::heartbeat", %e, "ASN lookup failed"),
        }
    }
    identity
}

/// The baseline the next switch compares against: the exit the live session
/// actually showed, with its identity.
#[derive(Debug, Clone)]
pub struct ObservedExit {
    pub ip: IpAddr,
    pub identity: Identity,
    /// True when the exit came from the link's STORED `latency.ip` because no
    /// provider answered (D9): decision lines say so.
    pub stale: bool,
}

impl ObservedExit {
    /// ` (stale)` marker for decision lines.
    #[must_use]
    pub(crate) const fn origin(&self) -> &'static str {
        if self.stale { " (stale)" } else { "" }
    }
}

// ── Probe tickets ───────────────────────────────────────────────────────

/// The result of one link probe the actor asked for.
#[derive(Debug, Clone)]
pub struct ProbeReport {
    pub ok: bool,
    pub exit: Option<IpAddr>,
    pub error: Option<String>,
}

/// Probe tickets by link: the actor inserts the sender, the event handler
/// removes it and reports. A `None` send means the row was not on the loaded
/// page (the handler still reports).
pub type ProbeQueue = Arc<
    std::sync::Mutex<
        std::collections::HashMap<(i64, i64), tokio::sync::mpsc::UnboundedSender<ProbeReport>>,
    >,
>;

/// A probe budget: one real ping (timeout × attempts) plus the exit phase and
/// scheduling slack.
const PROBE_WAIT: Duration = Duration::from_secs(90);

/// Ask the UI task for one Real Test and wait for its result.
async fn probe_link(
    probes: &ProbeQueue,
    owned: &Arc<std::sync::Mutex<std::collections::HashSet<(i64, i64)>>>,
    events: &tokio::sync::mpsc::Sender<crate::CoreEvent>,
    endpoint_id: i64,
    protocol_id: i64,
) -> ProbeReport {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    probes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((endpoint_id, protocol_id), tx);
    // Ownership outlives the ticket: a result that arrives after this await
    // timed out still stages RESULT+STAB off-page.
    owned
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((endpoint_id, protocol_id));
    let request = crate::CoreEvent::HeartbeatProbeRequest {
        endpoint_id,
        protocol_id,
    };
    if events.send(request).await.is_err() {
        let _ = probes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(endpoint_id, protocol_id));
        let _ = owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(endpoint_id, protocol_id));
        return ProbeReport {
            ok: false,
            exit: None,
            error: Some("event channel closed".to_string()),
        };
    }
    let Ok(Some(report)) = tokio::time::timeout(PROBE_WAIT, rx.recv()).await else {
        let _ = probes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(endpoint_id, protocol_id));
        let _ = owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(endpoint_id, protocol_id));
        return ProbeReport {
            ok: false,
            exit: None,
            error: Some("probe did not report".to_string()),
        };
    };
    report
}

// ── Baseline ────────────────────────────────────────────────────────────

/// Ask the provider chain, THROUGH the live session, for the exit address.
/// One request per provider at most; the chain is the fallback order.
async fn fetch_exit_via_proxy(
    proxy: &crate::state::ProxyEndpoint,
    provider: leas_config::IpProvider,
    timeout: Duration,
) -> Option<IpAddr> {
    let client = crate::ops::stream_import::http_client("leas-heartbeat", Some(proxy)).ok()?;
    for candidate in provider.fallback_chain() {
        let Ok(response) = client.get(candidate.url()).timeout(timeout).send().await else {
            continue;
        };
        if !response.status().is_success() {
            continue;
        }
        let Ok(body) = response.bytes().await else {
            continue;
        };
        if let Some(info) = candidate.parse(&body)
            && let Some(ip) = info
                .split('|')
                .next()
                .and_then(|part| part.trim().parse::<IpAddr>().ok())
        {
            return Some(ip);
        }
    }
    None
}

/// Refresh the baseline after `Connected`: the exit the live session shows,
/// with its identity. Falls back to the link's persisted exit IP when every
/// provider is blocked (spec D9).
pub(crate) fn spawn_baseline_refresh(state: &crate::AppState) {
    // An inert actor needs no baseline; without this guard every connect pays
    // a provider fetch for a feature the user never enabled.
    if !state.config.heartbeat.enabled {
        return;
    }
    let Some(proxy) = state.live_proxy.get() else {
        return;
    };
    // The connected link need not be on the loaded page (Heartbeat switches
    // off-page candidates), so the fallback exit is read from the DB by id.
    let connected = state.connected_link;
    let generation = Arc::clone(&state.heartbeat.generation);
    let gen_at_spawn = generation.load(std::sync::atomic::Ordering::Relaxed);
    let active_slot = Arc::clone(&state.heartbeat.active);
    let db = Arc::clone(&state.db);
    let provider = state.config.speed_test.ip_provider;
    let timeout = *state.config.speed_test.real_ping_timeout_secs;
    let restricted = state.config.heartbeat.policy.is_restricted();
    let geo = state.geo_ip.clone();
    let asn = state.asn_db.clone();
    let baseline = Arc::clone(&state.heartbeat.baseline);
    let hint = Arc::clone(&state.heartbeat.hint);
    let conf = state.config.heartbeat.clamped();
    let baseline_slot = Arc::clone(&baseline);
    tokio::spawn(async move {
        let () = async {
            let mut fallback = None;
            if let Some((protocol_id, endpoint_id)) = connected {
                let ids = [leas_db::models::EndpointId::new(endpoint_id)];
                if let Ok(rows) = db
                    .load_page_projection(&ids, leas_linkstate::LinkDomain::All)
                    .await
                    && let Some(row) = rows.into_iter().next()
                {
                    fallback = row
                        .links
                        .iter()
                        .find(|l| l.protocol_id.get() == protocol_id)
                        .and_then(exit_ip);
                }
            }
            let fetched = fetch_exit_via_proxy(&proxy, provider, timeout).await;
            let from_store = fetched.is_none();
            let exit = fetched.or(fallback);
            // A refresh that outlived its session must never touch the new
            // session's baseline: the pair decides, not just the generation (a
            // Heartbeat switch does not bump the USER generation).
            let still_current = || {
                generation.load(std::sync::atomic::Ordering::Relaxed) == gen_at_spawn
                    && *active_slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        == connected.map(|(protocol, endpoint)| (endpoint, protocol))
            };
            let Some(ip) = exit else {
                if still_current() {
                    *baseline
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                }
                tracing::warn!(
                    target: "tui::ops::heartbeat",
                    "baseline unknown: no exit-IP provider answered and the link has no stored exit"
                );
                return;
            };
            // mmdb work (and the 70 MB city artifact download) is only worth it
            // when a restricted policy will read the identity.
            if !still_current() {
                return;
            }
            let identity = if restricted {
                observe_identity(ip, geo.as_deref(), asn.as_deref()).await
            } else {
                Identity::default()
            };
            if !still_current() {
                return;
            }
            *baseline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ObservedExit {
                ip,
                identity,
                stale: from_store,
            });
        }
        .await;
        // The baseline just changed: the footer hint compares against it.
        refresh_hint(
            &db,
            conf.enabled,
            conf.policy,
            true,
            &baseline_slot,
            &active_slot,
            geo.as_deref(),
            asn.as_deref(),
            &hint,
        )
        .await;
    });
}

// ── Candidates ──────────────────────────────────────────────────────────

/// One switch candidate: the link an endpoint would dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) endpoint_id: i64,
    pub(crate) protocol_id: i64,
    pub(crate) exit: Option<IpAddr>,
}

/// The footer hint: how many eligible switch candidates the selected policy
/// sees right now. Recomputed off the render path (the footer only formats it).
#[derive(Debug, Clone, Copy)]
pub struct CandidateHint {
    pub policy: leas_config::SwitchPolicy,
    pub count: usize,
    /// When the count was last computed; the actor's periodic refresh skips a
    /// fresh hint so the full-domain walk runs at most every `HINT_PERIODIC_TTL`.
    pub at: std::time::Instant,
}

/// Minimum age before the actor's per-round hint refresh re-walks the Active
/// domain; connect/settings/baseline changes refresh immediately.
const HINT_PERIODIC_TTL: Duration = Duration::from_secs(300);

impl CandidateHint {
    /// The policy-specific wording of the hint.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self.policy {
            leas_config::SwitchPolicy::Unrestricted => "Alive",
            leas_config::SwitchPolicy::SameAsn => "Alive in same ASN",
            leas_config::SwitchPolicy::SameCountry => "Alive in same Country",
            leas_config::SwitchPolicy::SameContinent => "Alive in same Continent",
        }
    }
}

/// One candidate window request: what the actor asks the store for.
pub(crate) struct CandidateQuery<'a> {
    pub(crate) offset: usize,
    pub(crate) window: usize,
    pub(crate) policy: leas_config::SwitchPolicy,
    pub(crate) baseline: Option<&'a ObservedExit>,
    pub(crate) active: Option<(i64, i64)>,
}

const CURSOR_KEY: &str = "heartbeat.cursor";

async fn read_cursor(db: &leas_db::Database) -> usize {
    db.meta_get(CURSOR_KEY)
        .await
        .ok()
        .flatten()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

async fn write_cursor(db: &leas_db::Database, offset: usize) {
    if let Err(e) = db.meta_set(CURSOR_KEY, &offset.to_string()).await {
        tracing::warn!(target: "tui::ops::heartbeat", %e, "cursor write failed");
    }
}

/// The batch's effective probe concurrency while Heartbeat is armed: the
/// reserved slots come out of the user's budget, so total fan-out is
/// unchanged (spec D12). Never zero.
#[must_use]
pub(crate) fn effective_batch_concurrency(configured: usize, hb: &HeartbeatConfig) -> usize {
    let hb = hb.clamped();
    let reserved = if hb.enabled {
        hb.reserved_slots as usize
    } else {
        0
    };
    configured.max(1).saturating_sub(reserved).max(1)
}

/// How an observed exit relates to the policy. `Unknown` = no observed exit
/// (probed, then judged); `Violates` = observed and forbidden, never probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitClass {
    Satisfies,
    Violates,
    Unknown,
}

fn classify_exit(
    policy: leas_config::SwitchPolicy,
    baseline: Option<&ObservedExit>,
    exit: Option<IpAddr>,
    identity: &Identity,
) -> ExitClass {
    if exit.is_none() {
        return ExitClass::Unknown;
    }
    match baseline {
        Some(base) if policy_permits(policy, &base.identity, identity) => ExitClass::Satisfies,
        Some(_) => ExitClass::Violates,
        // No baseline can only reach here under Unrestricted (a restricted
        // policy with no baseline returns no candidates at all).
        None => ExitClass::Satisfies,
    }
}

/// What one stored row is worth as a switch candidate. ONE classifier used by
/// both the actor's window and the footer's count, so the hint never promises
/// a row the switch would skip.
enum RowVerdict {
    Skip,
    Satisfying(Candidate),
    Unknown(Candidate),
}

async fn classify_row(
    row: &leas_db::models::EndpointRow,
    policy: leas_config::SwitchPolicy,
    baseline: Option<&ObservedExit>,
    geo: Option<&leas_geoip::GeoIp>,
    asn: Option<&leas_geoip::AsnDb>,
    active: Option<(i64, i64)>,
) -> RowVerdict {
    let Some((link, _)) = row.active_protocol() else {
        return RowVerdict::Skip;
    };
    if link.purge_reason.is_some() {
        return RowVerdict::Skip;
    }
    // The link we are already on is not a switch target.
    if active.is_some_and(|(endpoint, _)| endpoint == row.endpoint.id.get()) {
        return RowVerdict::Skip;
    }
    let candidate = Candidate {
        endpoint_id: row.endpoint.id.get(),
        protocol_id: link.protocol_id.get(),
        exit: exit_ip(link),
    };
    match candidate.exit {
        Some(ip) => {
            let identity = identity_for(policy, ip, geo, asn).await;
            match classify_exit(policy, baseline, Some(ip), &identity) {
                ExitClass::Satisfies => RowVerdict::Satisfying(candidate),
                ExitClass::Violates => RowVerdict::Skip,
                ExitClass::Unknown => RowVerdict::Unknown(candidate),
            }
        }
        None => RowVerdict::Unknown(candidate),
    }
}

/// One window of candidates in ordering-law order, split as spec §4.3 says:
/// observed exits that satisfy the policy first, then unknown-exit rows (the
/// relay case, verified by the probe). A row whose observed exit violates the
/// policy is never included — probing it cannot pass the policy check.
///
/// Returns the next cursor offset; a window that reached the end wraps to 0.
async fn candidates(
    db: &leas_db::Database,
    offset: usize,
    window: usize,
    policy: leas_config::SwitchPolicy,
    baseline: Option<&ObservedExit>,
    geo: Option<&leas_geoip::GeoIp>,
    asn: Option<&leas_geoip::AsnDb>,
    active: Option<(i64, i64)>,
) -> (Vec<Candidate>, usize) {
    use leas_db::profiles_query::{PageRequest, PageSort};
    if policy.is_restricted() && baseline.is_none() {
        return (Vec::new(), offset);
    }
    let mut satisfying = Vec::new();
    let mut unknown = Vec::new();
    let mut off = offset;
    let mut next = 0;
    // Refill: excluded (violating/purged) rows must not shrink the window
    // below the eligible count the caller asked for. Bounded so one round
    // cannot walk the whole feed.
    for _page in 0..4 {
        let request = PageRequest {
            domain: leas_linkstate::LinkDomain::Active,
            active_threshold: 0,
            search: None,
            group_id: None,
            state: leas_linkstate::StateMask::ALL,
            sort: PageSort::Test,
            ascending: true,
            offset: off,
            limit: window.max(1),
        };
        let Ok(page) = db.profiles_page(&request).await else {
            // A read failure must not move the cursor: the window was never
            // examined.
            next = offset;
            break;
        };
        let total = usize::try_from(page.total).unwrap_or(usize::MAX);
        if page.ids.is_empty() {
            next = 0;
            break;
        }
        next = if page.offset.saturating_add(page.ids.len()) >= total {
            0
        } else {
            page.offset.saturating_add(page.ids.len())
        };
        let Ok(rows) = db
            .load_page_projection(&page.ids, leas_linkstate::LinkDomain::Active)
            .await
        else {
            next = off;
            break;
        };
        for row in rows {
            match classify_row(&row, policy, baseline, geo, asn, active).await {
                RowVerdict::Skip => {}
                RowVerdict::Satisfying(candidate) => satisfying.push(candidate),
                RowVerdict::Unknown(candidate) => unknown.push(candidate),
            }
        }
        if satisfying.len() + unknown.len() >= window || next == 0 {
            break;
        }
        off = next;
    }
    satisfying.extend(unknown);
    (satisfying, next)
}

/// The footer's question: how many `State::Alive` rows does the selected
/// policy accept as a switch target? Restricted levels count only an
/// observed exit whose identity satisfies the policy (an unknown exit cannot
/// prove "same X"); `Unrestricted` counts every alive non-purged row bar the
/// active endpoint. This is a subset of the actor's window, which also probes
/// unknown-exit rows. `None` on a store read error (the previous hint stays
/// rather than flashing zero).
async fn candidate_count(
    db: &leas_db::Database,
    policy: leas_config::SwitchPolicy,
    baseline: Option<&ObservedExit>,
    geo: Option<&leas_geoip::GeoIp>,
    asn: Option<&leas_geoip::AsnDb>,
    active: Option<(i64, i64)>,
) -> Option<usize> {
    use leas_db::profiles_query::{PageRequest, PageSort};
    const PAGE: usize = 500;
    if policy.is_restricted() && baseline.is_none() {
        return Some(0);
    }
    let mut count = 0usize;
    let mut offset = 0usize;
    loop {
        let request = PageRequest {
            domain: leas_linkstate::LinkDomain::Active,
            active_threshold: 0,
            search: None,
            group_id: None,
            state: leas_linkstate::StateMask::ALIVE,
            sort: PageSort::Test,
            ascending: true,
            offset,
            limit: PAGE,
        };
        let page = db.profiles_page(&request).await.ok()?;
        if page.ids.is_empty() {
            break;
        }
        let rows = db
            .load_page_projection(&page.ids, leas_linkstate::LinkDomain::Active)
            .await
            .ok()?;
        for row in rows {
            let verdict = classify_row(&row, policy, baseline, geo, asn, active).await;
            let counts = if policy.is_restricted() {
                matches!(verdict, RowVerdict::Satisfying(_))
            } else {
                !matches!(verdict, RowVerdict::Skip)
            };
            if counts {
                count += 1;
            }
        }
        let total = usize::try_from(page.total).unwrap_or(usize::MAX);
        offset = offset.saturating_add(page.ids.len());
        if offset >= total {
            break;
        }
    }
    Some(count)
}

/// Recompute and store the footer hint from a config snapshot. Clears it when
/// Heartbeat is disabled; a restricted policy without a baseline has no
/// eligible candidate (the actor refuses to pick one too).
#[allow(clippy::too_many_arguments)]
async fn refresh_hint(
    db: &leas_db::Database,
    enabled: bool,
    policy: leas_config::SwitchPolicy,
    force: bool,
    baseline: &std::sync::Mutex<Option<ObservedExit>>,
    active: &std::sync::Mutex<Option<(i64, i64)>>,
    geo: Option<&leas_geoip::GeoIp>,
    asn: Option<&leas_geoip::AsnDb>,
    hint: &std::sync::Mutex<Option<CandidateHint>>,
) {
    if !enabled {
        *hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        return;
    }
    if !force {
        let fresh = hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|hint| hint.policy == policy && hint.at.elapsed() < HINT_PERIODIC_TTL);
        if fresh {
            return;
        }
    }
    let base = baseline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let active_pair = *active
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if policy.is_restricted() && base.is_none() {
        *hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CandidateHint {
            policy,
            count: 0,
            at: std::time::Instant::now(),
        });
        return;
    }
    if let Some(count) = candidate_count(db, policy, base.as_ref(), geo, asn, active_pair).await {
        *hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CandidateHint {
            policy,
            count,
            at: std::time::Instant::now(),
        });
    }
}

/// Refresh the footer hint off the render path, from the live config snapshot.
pub(crate) fn spawn_hint_refresh(state: &crate::AppState) {
    let db = Arc::clone(&state.db);
    let conf = state.config.heartbeat.clamped();
    let baseline = Arc::clone(&state.heartbeat.baseline);
    let active = Arc::clone(&state.heartbeat.active);
    let geo = state.geo_ip.clone();
    let asn = state.asn_db.clone();
    let hint = Arc::clone(&state.heartbeat.hint);
    tokio::spawn(async move {
        refresh_hint(
            &db,
            conf.enabled,
            conf.policy,
            true,
            &baseline,
            &active,
            geo.as_deref(),
            asn.as_deref(),
            &hint,
        )
        .await;
    });
}

// ── Actor ports ─────────────────────────────────────────────────────────

/// What a requested switch came to.
pub(crate) enum SwitchOutcome {
    /// The session came up on the requested link.
    Up,
    /// The switch did not come up (failed connect, refused link, timeout).
    Down,
    /// The UI channel is closed: nothing more can be done this round.
    ChannelClosed,
}

/// The actor's effects, injected so the loop can be driven end-to-end without
/// a database, a network or the UI event loop. Production wiring is
/// [`LivePorts`]; tests script a fake.
pub(crate) trait ActorPorts {
    /// One full check round through `proxy`.
    async fn checks(
        &self,
        urls: &[&str],
        timeout: Duration,
        proxy: &crate::state::ProxyEndpoint,
    ) -> CheckRound;
    async fn probe(&self, endpoint_id: i64, protocol_id: i64) -> ProbeReport;
    async fn identify(&self, exit: IpAddr, policy: leas_config::SwitchPolicy) -> Identity;
    /// Ask for the switch and wait for the session to report that link.
    async fn switch_and_wait(
        &self,
        endpoint_id: i64,
        protocol_id: i64,
        generation: u64,
    ) -> SwitchOutcome;
    async fn candidate_window(&self, query: CandidateQuery<'_>) -> (Vec<Candidate>, usize);
    async fn load_cursor(&self) -> usize;
    async fn store_cursor(&self, offset: usize);
    fn session_live(&self) -> bool;
    fn round_changed(&self, proxy: &crate::state::ProxyEndpoint, gen0: u64) -> bool;
    /// The idle wait while Heartbeat is off or disconnected.
    async fn idle_poll(&self, secs: u64);
    /// Wait for the next round; `true` when the session changed instead.
    async fn next_round(&mut self, secs: u64) -> bool;
    async fn confirm_wait(&self);
    async fn backoff_wait(&self, delay: Duration);
    fn live_proxy(&self) -> Option<crate::state::ProxyEndpoint>;
    fn halted(&self) -> bool;
    fn log(&self, level: &str, message: String);
    /// Refresh the footer's candidate hint for the selected policy.
    async fn refresh_hint(&self, policy: leas_config::SwitchPolicy);
}

/// The production wiring: every effect is the real one.
struct LivePorts {
    db: Arc<leas_db::Database>,
    live: Arc<crate::state::LiveProxy>,
    geo: Option<Arc<leas_geoip::GeoIp>>,
    asn: Option<Arc<leas_geoip::AsnDb>>,
    events: tokio::sync::mpsc::Sender<crate::CoreEvent>,
    probes: ProbeQueue,
    owned: Arc<std::sync::Mutex<std::collections::HashSet<(i64, i64)>>>,
    active: Arc<std::sync::Mutex<Option<(i64, i64)>>>,
    generation: Arc<std::sync::atomic::AtomicU64>,
    connected: tokio::sync::watch::Receiver<bool>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    baseline: Arc<std::sync::Mutex<Option<ObservedExit>>>,
    hint: Arc<std::sync::Mutex<Option<CandidateHint>>>,
}

impl ActorPorts for LivePorts {
    async fn checks(
        &self,
        urls: &[&str],
        timeout: Duration,
        proxy: &crate::state::ProxyEndpoint,
    ) -> CheckRound {
        run_check_round(urls, timeout, Some(proxy)).await
    }

    async fn probe(&self, endpoint_id: i64, protocol_id: i64) -> ProbeReport {
        probe_link(
            &self.probes,
            &self.owned,
            &self.events,
            endpoint_id,
            protocol_id,
        )
        .await
    }

    async fn identify(&self, exit: IpAddr, policy: leas_config::SwitchPolicy) -> Identity {
        identity_for(policy, exit, self.geo.as_deref(), self.asn.as_deref()).await
    }

    async fn switch_and_wait(
        &self,
        endpoint_id: i64,
        protocol_id: i64,
        generation: u64,
    ) -> SwitchOutcome {
        let mut connected = self.connected.clone();
        if self
            .events
            .send(crate::CoreEvent::HeartbeatSwitch {
                endpoint_id,
                protocol_id,
                generation,
            })
            .await
            .is_err()
        {
            return SwitchOutcome::ChannelClosed;
        }
        if wait_switch_active(
            &mut connected,
            &self.active,
            &self.generation,
            generation,
            (endpoint_id, protocol_id),
            Duration::from_secs(20),
        )
        .await
        {
            SwitchOutcome::Up
        } else {
            SwitchOutcome::Down
        }
    }

    async fn candidate_window(&self, query: CandidateQuery<'_>) -> (Vec<Candidate>, usize) {
        candidates(
            &self.db,
            query.offset,
            query.window,
            query.policy,
            query.baseline,
            self.geo.as_deref(),
            self.asn.as_deref(),
            query.active,
        )
        .await
    }

    async fn load_cursor(&self) -> usize {
        read_cursor(&self.db).await
    }

    async fn store_cursor(&self, offset: usize) {
        write_cursor(&self.db, offset).await;
    }

    fn session_live(&self) -> bool {
        *self.connected.borrow()
    }

    fn round_changed(&self, proxy: &crate::state::ProxyEndpoint, gen0: u64) -> bool {
        round_changed(&self.generation, &self.live, proxy, gen0, &self.connected)
    }

    async fn idle_poll(&self, secs: u64) {
        let mut connected = self.connected.clone();
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(secs)) => {}
            _ = connected.changed() => {}
        }
    }

    async fn next_round(&mut self, secs: u64) -> bool {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(secs)) => false,
            res = self.connected.changed() => res.is_ok(),
        }
    }

    async fn confirm_wait(&self) {
        tokio::time::sleep(CONFIRM_DELAY).await;
    }

    async fn backoff_wait(&self, delay: Duration) {
        tokio::time::sleep(delay).await;
    }

    fn live_proxy(&self) -> Option<crate::state::ProxyEndpoint> {
        self.live.get()
    }

    fn halted(&self) -> bool {
        self.shutdown.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn log(&self, level: &str, message: String) {
        log(&self.events, level, message);
    }

    async fn refresh_hint(&self, policy: leas_config::SwitchPolicy) {
        refresh_hint(
            &self.db,
            true,
            policy,
            false,
            &self.baseline,
            &self.active,
            self.geo.as_deref(),
            self.asn.as_deref(),
            &self.hint,
        )
        .await;
    }
}

// ── Actor ───────────────────────────────────────────────────────────────

/// Whether the round's session changed under it (user connect/stop or a dead
/// tunnel). Any change aborts the decision.
fn round_changed(
    generation: &Arc<std::sync::atomic::AtomicU64>,
    live: &crate::state::LiveProxy,
    proxy: &crate::state::ProxyEndpoint,
    gen0: u64,
    connected: &tokio::sync::watch::Receiver<bool>,
) -> bool {
    generation.load(std::sync::atomic::Ordering::Relaxed) != gen0
        || live.get().as_ref() != Some(proxy)
        || !*connected.borrow()
}

/// Wait until the session reports Connected AND the active pair is the
/// candidate we asked for, bounded. A manual connect elsewhere during the
/// switch therefore cannot be mistaken for our success.
async fn wait_switch_active(
    connected: &mut tokio::sync::watch::Receiver<bool>,
    active: &Arc<std::sync::Mutex<Option<(i64, i64)>>>,
    generation: &Arc<std::sync::atomic::AtomicU64>,
    gen0: u64,
    expected: (i64, i64),
    budget: Duration,
) -> bool {
    fn matches(
        connected: &tokio::sync::watch::Receiver<bool>,
        active: &Arc<std::sync::Mutex<Option<(i64, i64)>>>,
        generation: &Arc<std::sync::atomic::AtomicU64>,
        gen0: u64,
        expected: (i64, i64),
    ) -> bool {
        generation.load(std::sync::atomic::Ordering::Relaxed) == gen0
            && *connected.borrow()
            && *active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                == Some(expected)
    }
    if matches(connected, active, generation, gen0, expected) {
        return true;
    }
    let waited = tokio::time::timeout(budget, async {
        loop {
            tokio::select! {
                changed = connected.changed() => {
                    if changed.is_err() {
                        return false;
                    }
                }
                // Safety poll: a wakeup that races the pair write must not
                // cost the whole budget.
                () = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
            if matches(connected, active, generation, gen0, expected) {
                return true;
            }
        }
    })
    .await;
    matches!(waited, Ok(true))
}

fn log(events: &tokio::sync::mpsc::Sender<crate::CoreEvent>, level: &str, message: String) {
    let _ = events.try_send(crate::CoreEvent::TuiLog {
        target: "tui::ops::heartbeat".into(),
        level: level.into(),
        message: message.into(),
        detail: None,
        timestamp_nanos: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)),
        persisted: false,
    });
}

/// Spawn the Heartbeat loop. Inert until a config enables it; the task exits
/// with the process shutdown flag.
pub fn spawn(state: &mut crate::AppState) {
    let Some(events) = state.core_event_tx.clone() else {
        return;
    };
    let config = Arc::clone(&state.heartbeat.config);
    *config
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = state.config.heartbeat.clamped();
    let ports = LivePorts {
        db: Arc::clone(&state.db),
        live: Arc::clone(&state.live_proxy),
        geo: state.geo_ip.clone(),
        asn: state.asn_db.clone(),
        events,
        probes: Arc::clone(&state.heartbeat.pending_probes),
        owned: Arc::clone(&state.heartbeat.owned_probes),
        active: Arc::clone(&state.heartbeat.active),
        generation: Arc::clone(&state.heartbeat.generation),
        connected: state.heartbeat.connected.subscribe(),
        shutdown: Arc::clone(&state.shutdown_token),
        baseline: Arc::clone(&state.heartbeat.baseline),
        hint: Arc::clone(&state.heartbeat.hint),
    };
    tokio::spawn(actor_loop(
        ports,
        config,
        Arc::clone(&state.heartbeat.baseline),
        Arc::clone(&state.heartbeat.active),
        Arc::clone(&state.heartbeat.generation),
    ));
}

async fn actor_loop<P: ActorPorts>(
    mut ports: P,
    config: Arc<std::sync::RwLock<HeartbeatConfig>>,
    baseline: Arc<std::sync::Mutex<Option<ObservedExit>>>,
    active: Arc<std::sync::Mutex<Option<(i64, i64)>>>,
    generation: Arc<std::sync::atomic::AtomicU64>,
) {
    let mut backoff = Duration::from_secs(60);
    loop {
        if ports.halted() {
            break;
        }
        let conf = config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .clamped();
        if !conf.enabled || !ports.session_live() {
            // A settings save rewrites the config without touching the watch
            // channel, so poll it too (five seconds of latency on enable).
            ports.idle_poll(5).await;
            continue;
        }
        if ports.next_round(conf.interval_secs).await {
            continue;
        }
        if !ports.session_live() {
            continue;
        }
        let Some(proxy) = ports.live_proxy() else {
            continue;
        };
        // Snapshot the USER generation at the round's start: a manual connect
        // or stop anywhere in the round aborts it (spec §5).
        let gen0 = generation.load(std::sync::atomic::Ordering::Relaxed);
        // The footer hint follows the same inputs; refresh once per round.
        ports.refresh_hint(conf.policy).await;
        let urls = conf.usable_check_urls();
        let timeout = Duration::from_secs(conf.check_timeout_secs);
        let first = ports.checks(&urls, timeout, &proxy).await;
        if !first.all_failed() || ports.round_changed(&proxy, gen0) {
            backoff = Duration::from_secs(60);
            continue;
        }
        ports.confirm_wait().await;
        if ports.round_changed(&proxy, gen0) {
            continue;
        }
        let second = ports.checks(&urls, timeout, &proxy).await;
        if !second.all_failed() || ports.round_changed(&proxy, gen0) {
            backoff = Duration::from_secs(60);
            continue;
        }
        ports.log(
            "warn",
            format!(
                "heartbeat: {} of {} check targets failed twice",
                second.failed, second.targets
            ),
        );
        // The active link is always re-tested before any switch (D3).
        let active_link = *active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((endpoint_id, protocol_id)) = active_link {
            let report = ports.probe(endpoint_id, protocol_id).await;
            if report.ok {
                // A successful Real Test is the tunnel proof (D3). The exit IP
                // is a SEPARATE phase that can fail on provider censorship —
                // it must not turn a healthy tunnel into a "dead" one.
                if let Some(exit) = report.exit {
                    let identity = ports.identify(exit, conf.policy).await;
                    *baseline
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ObservedExit {
                        ip: exit,
                        identity,
                        stale: false,
                    });
                }
                ports.log(
                    "info",
                    "heartbeat: checks are blocked but the tunnel is healthy; staying".to_string(),
                );
                backoff = Duration::from_secs(60);
                continue;
            }
        }
        let policy = conf.policy;
        if policy.is_restricted() {
            // A policy switched to a restricted level while the baseline grew
            // under Unrestricted: the identity was skipped then, so fill it
            // now from the stored exit IP (D8/D9).
            let needs_identity = baseline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .filter(|base| base.identity == Identity::default())
                .map(|base| base.ip);
            if let Some(ip) = needs_identity {
                let identity = ports.identify(ip, policy).await;
                let mut slot = baseline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(base) = slot.as_mut()
                    && base.identity == Identity::default()
                {
                    base.identity = identity;
                }
            }
            if policy == SwitchPolicy::SameAsn
                && baseline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                    .is_none_or(|base| base.identity.asn.is_none())
            {
                ports.log(
                    "warn",
                    "heartbeat: no ASN identity available (GeoLite2-ASN.mmdb missing or the answer empty); Same ASN cannot be satisfied"
                        .to_string(),
                );
            }
        }
        let base = baseline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let offset = ports.load_cursor().await;
        let active_snapshot = *active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (found, next) = ports
            .candidate_window(CandidateQuery {
                offset,
                window: conf.round_k,
                policy,
                baseline: base.as_ref(),
                active: active_snapshot,
            })
            .await;
        let mut switched = false;
        let mut aborted = false;
        let window_len = found.len();
        for candidate in found.into_iter().take(conf.attempt_cap as usize) {
            // A user action (disconnect/reconnect) mid-round aborts the
            // decision: never fight the user's network choice.
            if !ports.session_live()
                || generation.load(std::sync::atomic::Ordering::Relaxed) != gen0
            {
                ports.log(
                    "info",
                    "heartbeat: round aborted (session changed)".to_string(),
                );
                break;
            }
            let report = ports
                .probe(candidate.endpoint_id, candidate.protocol_id)
                .await;
            let Some(exit) = report.exit else {
                ports.log(
                    "debug",
                    format!(
                        "heartbeat: candidate {}:{} rejected: {}",
                        candidate.endpoint_id,
                        candidate.protocol_id,
                        report
                            .error
                            .unwrap_or_else(|| "no exit IP observed".to_string())
                    ),
                );
                continue;
            };
            if !report.ok {
                continue;
            }
            let identity = ports.identify(exit, policy).await;
            if policy.is_restricted() {
                let Some(base) = base.as_ref() else {
                    ports.log(
                        "warn",
                        "heartbeat: baseline identity is unknown; staying".to_string(),
                    );
                    break;
                };
                if !policy_permits(policy, &base.identity, &identity) {
                    ports.log(
                        "info",
                        format!(
                            "heartbeat: candidate {}:{} rejected by policy {}: {} -> {}{}",
                            candidate.endpoint_id,
                            candidate.protocol_id,
                            policy,
                            base.identity.describe(),
                            identity.describe(),
                            base.origin()
                        ),
                    );
                    continue;
                }
            }
            if !ports.session_live()
                || generation.load(std::sync::atomic::Ordering::Relaxed) != gen0
            {
                ports.log(
                    "info",
                    "heartbeat: round aborted (session changed)".to_string(),
                );
                break;
            }
            match ports
                .switch_and_wait(candidate.endpoint_id, candidate.protocol_id, gen0)
                .await
            {
                SwitchOutcome::ChannelClosed => {
                    aborted = true;
                    break;
                }
                SwitchOutcome::Down => {}
                SwitchOutcome::Up => {
                    // An unhealthy new link is not a success: try the next one
                    // now rather than after a whole interval.
                    let healthy = match ports.live_proxy() {
                        Some(new_proxy) => {
                            !ports.checks(&urls, timeout, &new_proxy).await.all_failed()
                        }
                        None => true,
                    };
                    if !healthy || generation.load(std::sync::atomic::Ordering::Relaxed) != gen0 {
                        ports.log(
                            "warn",
                            "heartbeat: the new link is unhealthy or the session changed; trying the next candidate"
                                .to_string(),
                        );
                        continue;
                    }
                    *baseline
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ObservedExit {
                        ip: exit,
                        identity: identity.clone(),
                        stale: false,
                    });
                    let decision = base.as_ref().map_or_else(
                        || format!("heartbeat: switched -> {exit}"),
                        |base| {
                            format!(
                                "heartbeat: switched {} -> {} ({} -> {}){}",
                                base.ip,
                                exit,
                                base.identity.describe(),
                                identity.describe(),
                                base.origin()
                            )
                        },
                    );
                    ports.log("info", decision);
                    switched = true;
                    if generation.load(std::sync::atomic::Ordering::Relaxed) == gen0 {
                        ports.refresh_hint(conf.policy).await;
                    }
                    break;
                }
            }
        }
        // Persist the window only after it settled: an aborted round must not
        // skip unexamined rows, and a capped window advances by the attempts
        // it actually made rather than past the unattempted tail.
        if !aborted {
            let cap = conf.attempt_cap as usize;
            if window_len > cap {
                ports.store_cursor(offset.saturating_add(cap)).await;
            } else {
                ports.store_cursor(next).await;
            }
        }
        if switched {
            backoff = Duration::from_secs(60);
            continue;
        }
        ports.log(
            "warn",
            format!(
                "heartbeat: no eligible candidate; staying and retrying in {}s",
                backoff.as_secs()
            ),
        );
        ports.backoff_wait(backoff).await;
        let cap = Duration::from_secs(conf.backoff_cap_secs);
        backoff = (backoff * 2).min(cap);
    }
}

#[cfg(test)]
mod transport_tests {
    use super::{
        CONFIRM_DELAY, CheckRound, ExitClass, Identity, ObservedExit, classify_exit,
        run_check_round,
    };
    use leas_config::SwitchPolicy;
    use std::net::SocketAddr;
    use std::time::Duration;

    /// One-shot HTTP/1.1 responder: reads the request and answers `status`.
    async fn serve_http_status(status: u16) -> SocketAddr {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut head = [0u8; 2048];
                let _ = stream.read(&mut head).await;
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        addr
    }

    async fn serve_http_once() -> SocketAddr {
        serve_http_status(200).await
    }

    /// D2: a COMPLETE response is reachable even when only one target
    /// answers; a refused connection is the failure class the loop counts.
    #[tokio::test]
    async fn a_partial_failure_is_not_an_all_fail() {
        let live = serve_http_once().await;
        let live_url = format!("http://{live}/ok");
        let dead_url = "http://127.0.0.1:1/".to_string();
        let round = run_check_round(
            &[live_url.as_str(), dead_url.as_str()],
            Duration::from_secs(2),
            None,
        )
        .await;
        assert_eq!(
            round,
            CheckRound {
                targets: 2,
                failed: 1
            }
        );
        assert!(!round.all_failed());
    }

    /// D2: the verdict is TRANSPORT, not status. A 500 is a complete response
    /// — the tunnel carried it — so a status-filter regression must fail here.
    #[tokio::test]
    async fn a_mid_failure_status_is_still_reachable() {
        let addr = serve_http_status(500).await;
        let url = format!("http://{addr}/boom");
        let round = run_check_round(&[url.as_str()], Duration::from_secs(2), None).await;
        assert_eq!(
            round,
            CheckRound {
                targets: 1,
                failed: 0
            }
        );
        assert!(!round.all_failed());
    }

    /// The trigger needs EVERY target down, and zero configured targets must
    /// never read as "everything failed".
    #[tokio::test]
    async fn only_dead_targets_fail_the_round_and_no_targets_never_does() {
        let round = run_check_round(
            &["http://127.0.0.1:1/", "http://127.0.0.2:1/"],
            Duration::from_secs(1),
            None,
        )
        .await;
        assert_eq!(
            round,
            CheckRound {
                targets: 2,
                failed: 2
            }
        );
        assert!(round.all_failed());

        let empty = run_check_round(&[], CONFIRM_DELAY, None).await;
        assert_eq!(
            empty,
            CheckRound {
                targets: 0,
                failed: 0
            }
        );
        assert!(!empty.all_failed());
    }

    /// A user session change, a different live proxy, or a dead session each
    /// abort the round; the untouched session does not.
    #[tokio::test]
    async fn round_changed_detects_generation_proxy_and_session() {
        use super::round_changed;
        use crate::state::{LiveProxy, ProxyEndpoint};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        let live = LiveProxy::default();
        let proxy = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 1080,
        };
        live.set(proxy.clone());
        let generation = Arc::new(AtomicU64::new(3));
        let (tx, connected) = tokio::sync::watch::channel(true);
        assert!(!round_changed(&generation, &live, &proxy, 3, &connected));
        generation.fetch_add(1, Ordering::Relaxed);
        assert!(round_changed(&generation, &live, &proxy, 3, &connected));
        generation.store(3, Ordering::Relaxed);
        live.set(ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 1081,
        });
        assert!(round_changed(&generation, &live, &proxy, 3, &connected));
        live.set(proxy.clone());
        let _ = tx.send_replace(false);
        assert!(round_changed(&generation, &live, &proxy, 3, &connected));
    }

    /// The switch wait must reject a user session change (generation) and a
    /// different active pair, even when Connected is true.
    #[tokio::test]
    async fn switch_wait_requires_the_round_generation_and_pair() {
        use super::wait_switch_active;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let active = Arc::new(std::sync::Mutex::new(Some((1, 2))));
        let generation = Arc::new(AtomicU64::new(5));
        let _ = tx.send_replace(true);
        assert!(
            wait_switch_active(
                &mut rx,
                &active,
                &generation,
                5,
                (1, 2),
                Duration::from_millis(50)
            )
            .await
        );
        // A user session change bumps the generation and fails the wait.
        generation.fetch_add(1, Ordering::Relaxed);
        assert!(
            !wait_switch_active(
                &mut rx,
                &active,
                &generation,
                5,
                (1, 2),
                Duration::from_millis(50)
            )
            .await
        );
        // A different active pair fails even at the right generation.
        generation.store(7, Ordering::Relaxed);
        *active.lock().unwrap() = Some((9, 9));
        assert!(
            !wait_switch_active(
                &mut rx,
                &active,
                &generation,
                7,
                (1, 2),
                Duration::from_millis(50)
            )
            .await
        );
    }

    /// The reserved slice comes out of the batch's budget, and an idle
    /// Heartbeat changes nothing (D12).
    #[test]
    fn reserved_slice_reduces_the_batch_budget() {
        use super::effective_batch_concurrency;
        use leas_config::HeartbeatConfig;
        let idle = HeartbeatConfig::default();
        assert_eq!(effective_batch_concurrency(10, &idle), 10);
        let armed = HeartbeatConfig {
            enabled: true,
            reserved_slots: 4,
            ..HeartbeatConfig::default()
        };
        assert_eq!(effective_batch_concurrency(10, &armed), 6);
        assert_eq!(effective_batch_concurrency(2, &armed), 1);
        assert_eq!(effective_batch_concurrency(0, &armed), 1);
    }

    /// The candidate ordering split: an observed violating exit is excluded,
    /// an unknown exit is only probed, and a satisfying one is first.
    #[test]
    fn exit_classification_orders_candidates() {
        let base = ObservedExit {
            ip: "203.0.113.1".parse().expect("ip"),
            identity: Identity {
                asn: Some(1),
                country: Some("US".into()),
                continent: Some("NA".into()),
            },
            stale: false,
        };
        let same = Identity {
            asn: Some(1),
            country: Some("US".into()),
            continent: Some("NA".into()),
        };
        let other = Identity {
            asn: Some(2),
            country: Some("DE".into()),
            continent: Some("EU".into()),
        };
        let ip = "203.0.113.9".parse().ok();
        assert_eq!(
            classify_exit(SwitchPolicy::SameAsn, Some(&base), ip, &same),
            ExitClass::Satisfies
        );
        assert_eq!(
            classify_exit(SwitchPolicy::SameAsn, Some(&base), ip, &other),
            ExitClass::Violates
        );
        assert_eq!(
            classify_exit(SwitchPolicy::SameAsn, Some(&base), None, &same),
            ExitClass::Unknown
        );
    }
}

#[cfg(test)]
mod candidate_tests {
    use super::candidates;
    use crate::ops::profiles::test_support::fake_row;
    use leas_config::SwitchPolicy;
    use leas_db::models::{Latency, ProfileStats, ProtocolId};

    /// Persist one fixture row: endpoint + protocol + link, fresh enough to be
    /// in the Active domain (a 1970 stamp lands in Purgatory).
    async fn persist(db: &leas_db::Database, row: &leas_db::models::EndpointRow, pid: ProtocolId) {
        db.upsert_endpoint(&row.endpoint).await.unwrap();
        db.upsert_protocol(row.protocols.get(&pid).unwrap())
            .await
            .unwrap();
        let link = row
            .links
            .iter()
            .find(|l| l.protocol_id == pid)
            .expect("link");
        db.upsert_link(link).await.unwrap();
    }

    fn fresh_row(id: i64, host: &str) -> leas_db::models::EndpointRow {
        let mut row = fake_row(id, host, 1);
        row.links[0].last_seen_at = leas_db::models::now_epoch();
        row
    }

    /// Spec §4.3: observed exits first, unknown-exit rows after them, purged
    /// rows never; the window's end wraps the cursor to zero.
    #[tokio::test]
    async fn candidates_order_observed_before_unknown_and_skip_purged() {
        let dir = tempfile::tempdir().unwrap();
        let db = leas_db::Database::open(dir.path().join("t.db"))
            .await
            .unwrap();

        let observed = fresh_row(1, "1.1.1.1");
        let pid1 = observed.links[0].protocol_id;
        let mut observed_link = observed.links[0].clone();
        observed_link.latency = Latency::real_with_ip(10, Some("9.9.9.9".to_string()));
        let mut observed = observed;
        observed.links[0] = observed_link;
        persist(&db, &observed, pid1).await;

        let unknown = fresh_row(2, "2.2.2.2");
        let pid2 = unknown.links[0].protocol_id;
        persist(&db, &unknown, pid2).await;

        let purged = fresh_row(3, "3.3.3.3");
        let pid3 = purged.links[0].protocol_id;
        let mut purged_link: ProfileStats = purged.links[0].clone();
        purged_link.purge_reason = Some(leas_db::models::PurgeReason::OriginUnreachable);
        let mut purged = purged;
        purged.links[0] = purged_link;
        persist(&db, &purged, pid3).await;

        let (found, next) = candidates(
            &db,
            0,
            10,
            SwitchPolicy::Unrestricted,
            None,
            None,
            None,
            None,
        )
        .await;
        let ids: Vec<i64> = found.iter().map(|c| c.endpoint_id).collect();
        assert_eq!(
            ids,
            vec![1, 2],
            "observed exit first, unknown second, purged never"
        );
        assert_eq!(next, 0, "a window that reached the end wraps");
    }

    /// A restricted policy excludes an OBSERVED exit that violates it (vs an
    /// unknown-exit row, which would be probed). With no mmdb identity the
    /// candidate cannot satisfy `SameAsn`, so it must be absent from the window.
    #[tokio::test]
    async fn a_restricted_policy_excludes_a_known_violating_exit() {
        let dir = tempfile::tempdir().unwrap();
        let db = leas_db::Database::open(dir.path().join("t.db"))
            .await
            .unwrap();
        let mut row = fresh_row(1, "1.1.1.1");
        let pid = row.links[0].protocol_id;
        row.links[0].latency = Latency::real_with_ip(10, Some("9.9.9.9".to_string()));
        persist(&db, &row, pid).await;

        let baseline = super::ObservedExit {
            ip: "8.8.8.8".parse().unwrap(),
            identity: super::Identity {
                asn: Some(1),
                country: None,
                continent: None,
            },
            stale: false,
        };
        let (found, _) = candidates(
            &db,
            0,
            10,
            SwitchPolicy::SameAsn,
            Some(&baseline),
            None,
            None,
            None,
        )
        .await;
        assert!(
            found.is_empty(),
            "a known violating exit is never a candidate"
        );
    }

    /// The footer count and the actor's window share one classifier: the
    /// count must exclude the active link and purged rows just as the window
    /// does, and a restricted policy with no baseline counts nothing.
    #[tokio::test]
    async fn candidate_count_follows_the_window_rule() {
        let dir = tempfile::tempdir().unwrap();
        let db = leas_db::Database::open(dir.path().join("t.db"))
            .await
            .unwrap();

        // `State::Alive` = newest ring sample succeeded and no failure marker;
        // an empty-ring fixture would be filtered out by the hint's ALIVE mask
        // before the policy is considered.
        let make_alive = |mut row: leas_db::models::EndpointRow| {
            let (mask, len) = leas_db::endpoint_rank::append_sample(0, 0, true);
            row.links[0].stab_mask = mask.cast_signed();
            row.links[0].stab_len = i64::from(len);
            row
        };

        let observed = make_alive(fresh_row(1, "1.1.1.1"));
        let pid1 = observed.links[0].protocol_id;
        let mut link = observed.links[0].clone();
        link.latency = Latency::real_with_ip(10, Some("9.9.9.9".to_string()));
        let mut observed = observed;
        observed.links[0] = link;
        persist(&db, &observed, pid1).await;

        let unknown = make_alive(fresh_row(2, "2.2.2.2"));
        let pid2 = unknown.links[0].protocol_id;
        persist(&db, &unknown, pid2).await;

        let purged = make_alive(fresh_row(3, "3.3.3.3"));
        let pid3 = purged.links[0].protocol_id;
        let mut link = purged.links[0].clone();
        link.purge_reason = Some(leas_db::models::PurgeReason::OriginUnreachable);
        let mut purged = purged;
        purged.links[0] = link;
        persist(&db, &purged, pid3).await;

        let count =
            super::candidate_count(&db, SwitchPolicy::Unrestricted, None, None, None, None).await;
        assert_eq!(
            count,
            Some(2),
            "alive observed + alive unknown; purged excluded"
        );

        let count_active = super::candidate_count(
            &db,
            SwitchPolicy::Unrestricted,
            None,
            None,
            None,
            Some((1, 0)),
        )
        .await;
        assert_eq!(
            count_active,
            Some(1),
            "the active endpoint is not a candidate"
        );

        let baseline = super::ObservedExit {
            ip: "8.8.8.8".parse().unwrap(),
            identity: super::Identity {
                asn: None,
                country: Some(std::sync::Arc::from("RU")),
                continent: None,
            },
            stale: false,
        };
        let restricted = super::candidate_count(
            &db,
            SwitchPolicy::SameCountry,
            Some(&baseline),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(
            restricted,
            Some(0),
            "an unknown-exit row cannot prove the same country; the observed exit has no identity"
        );
        let no_baseline =
            super::candidate_count(&db, SwitchPolicy::SameCountry, None, None, None, None).await;
        assert_eq!(no_baseline, Some(0), "a restricted policy with no baseline");
    }
}

#[cfg(test)]
mod actor_tests {
    // The fake is synchronous by construction: the loop's async ports are
    // awaited by the actor, not here.
    #![allow(clippy::significant_drop_tightening)]
    use super::{
        ActorPorts, Candidate, CandidateQuery, CheckRound, Identity, ObservedExit, ProbeReport,
        SwitchOutcome, actor_loop,
    };
    use leas_config::{HeartbeatConfig, SwitchPolicy};
    use std::collections::VecDeque;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    struct Script {
        /// One entry per check round: `true` = every target failed.
        checks: VecDeque<bool>,
        /// Reports, in call order (the active-link probe first).
        reports: VecDeque<ProbeReport>,
        /// Switch results, in call order.
        switches: VecDeque<SwitchOutcome>,
        /// Candidate windows, in call order.
        windows: VecDeque<(Vec<Candidate>, usize)>,
        /// Exit identities, in call order.
        identities: VecDeque<Identity>,
        /// `round_changed` answers (default `false`).
        changed: VecDeque<bool>,
        probe_calls: Vec<(i64, i64)>,
        switch_calls: Vec<(i64, i64, u64)>,
        saved: Vec<usize>,
        cursor: usize,
        logs: Vec<(String, String)>,
        session_live: bool,
        proxy: crate::state::ProxyEndpoint,
    }

    impl Script {
        fn new() -> Self {
            Self {
                checks: VecDeque::new(),
                reports: VecDeque::new(),
                switches: VecDeque::new(),
                windows: VecDeque::new(),
                identities: VecDeque::new(),
                changed: VecDeque::new(),
                probe_calls: Vec::new(),
                switch_calls: Vec::new(),
                saved: Vec::new(),
                cursor: 0,
                logs: Vec::new(),
                session_live: true,
                proxy: crate::state::ProxyEndpoint {
                    host: "127.0.0.1".to_string(),
                    port: 1080,
                },
            }
        }

        fn finished(&self) -> bool {
            self.checks.is_empty()
        }
    }

    struct FakePorts {
        script: Arc<Mutex<Script>>,
        shutdown: Arc<AtomicBool>,
    }

    impl FakePorts {
        fn new(script: Script) -> (Self, Arc<Mutex<Script>>, Arc<AtomicBool>) {
            let script = Arc::new(Mutex::new(script));
            let shutdown = Arc::new(AtomicBool::new(false));
            (
                Self {
                    script: Arc::clone(&script),
                    shutdown: Arc::clone(&shutdown),
                },
                script,
                shutdown,
            )
        }
    }

    fn lock(script: &Mutex<Script>) -> std::sync::MutexGuard<'_, Script> {
        script
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn exit(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    fn ok_report(n: u8) -> ProbeReport {
        ProbeReport {
            ok: true,
            exit: Some(exit(n)),
            error: None,
        }
    }

    fn failed_report() -> ProbeReport {
        ProbeReport {
            ok: false,
            exit: None,
            error: Some("dial failed".to_string()),
        }
    }

    fn candidate(endpoint_id: i64, protocol_id: i64, observed: Option<IpAddr>) -> Candidate {
        Candidate {
            endpoint_id,
            protocol_id,
            exit: observed,
        }
    }

    fn identity(country: &str) -> Identity {
        Identity {
            asn: None,
            country: Some(Arc::from(country)),
            continent: None,
        }
    }

    impl ActorPorts for FakePorts {
        async fn checks(
            &self,
            _urls: &[&str],
            _timeout: Duration,
            _proxy: &crate::state::ProxyEndpoint,
        ) -> CheckRound {
            tokio::task::yield_now().await;
            let failed = lock(&self.script).checks.pop_front().unwrap_or(true);
            CheckRound {
                targets: 1,
                failed: usize::from(failed),
            }
        }

        async fn probe(&self, endpoint_id: i64, protocol_id: i64) -> ProbeReport {
            tokio::task::yield_now().await;
            let mut script = lock(&self.script);
            script.probe_calls.push((endpoint_id, protocol_id));
            script.reports.pop_front().unwrap_or_else(failed_report)
        }

        async fn identify(&self, _exit: IpAddr, _policy: SwitchPolicy) -> Identity {
            tokio::task::yield_now().await;
            lock(&self.script)
                .identities
                .pop_front()
                .unwrap_or_default()
        }

        async fn switch_and_wait(
            &self,
            endpoint_id: i64,
            protocol_id: i64,
            generation: u64,
        ) -> SwitchOutcome {
            tokio::task::yield_now().await;
            let mut script = lock(&self.script);
            script
                .switch_calls
                .push((endpoint_id, protocol_id, generation));
            script.switches.pop_front().unwrap_or(SwitchOutcome::Down)
        }

        async fn candidate_window(&self, query: CandidateQuery<'_>) -> (Vec<Candidate>, usize) {
            tokio::task::yield_now().await;
            let mut script = lock(&self.script);
            script.cursor = query.offset;
            script
                .windows
                .pop_front()
                .unwrap_or_else(|| (Vec::new(), 0))
        }

        async fn load_cursor(&self) -> usize {
            tokio::task::yield_now().await;
            lock(&self.script).cursor
        }

        async fn store_cursor(&self, offset: usize) {
            tokio::task::yield_now().await;
            let mut script = lock(&self.script);
            script.cursor = offset;
            script.saved.push(offset);
        }

        fn session_live(&self) -> bool {
            lock(&self.script).session_live
        }

        fn round_changed(&self, _proxy: &crate::state::ProxyEndpoint, _gen0: u64) -> bool {
            lock(&self.script).changed.pop_front().unwrap_or(false)
        }

        async fn idle_poll(&self, _secs: u64) {
            tokio::task::yield_now().await;
        }

        async fn next_round(&mut self, _secs: u64) -> bool {
            tokio::task::yield_now().await;
            let script = lock(&self.script);
            if script.finished() {
                // End the loop: the actor checks `halted()` at its top.
                self.shutdown.store(true, Ordering::Relaxed);
                return true;
            }
            false
        }

        async fn confirm_wait(&self) {}

        async fn backoff_wait(&self, _delay: Duration) {}

        fn live_proxy(&self) -> Option<crate::state::ProxyEndpoint> {
            Some(lock(&self.script).proxy.clone())
        }

        fn halted(&self) -> bool {
            self.shutdown.load(Ordering::Relaxed)
        }

        fn log(&self, level: &str, message: String) {
            lock(&self.script).logs.push((level.to_string(), message));
        }

        async fn refresh_hint(&self, _policy: SwitchPolicy) {
            tokio::task::yield_now().await;
        }
    }

    /// Run the actor to completion on a scripted round.
    async fn run(
        script: Script,
        policy: SwitchPolicy,
        baseline: Option<ObservedExit>,
    ) -> (Arc<Mutex<Script>>, Arc<Mutex<Option<ObservedExit>>>) {
        let (ports, state, _shutdown) = FakePorts::new(script);
        let config = Arc::new(std::sync::RwLock::new(HeartbeatConfig {
            enabled: true,
            policy,
            ..HeartbeatConfig::default()
        }));
        let baseline = Arc::new(Mutex::new(baseline));
        let active = Arc::new(Mutex::new(Some((10, 11))));
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let handle = tokio::spawn(actor_loop(
            ports,
            config,
            Arc::clone(&baseline),
            active,
            generation,
        ));
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("the actor terminates")
            .expect("the actor task does not panic");
        (state, baseline)
    }

    #[tokio::test]
    async fn a_still_healthy_tunnel_is_kept_and_its_exit_refreshes_the_baseline() {
        let mut script = Script::new();
        script.checks.extend([true, true]);
        script.reports.push_back(ok_report(7));
        let (state, baseline) = run(script, SwitchPolicy::Unrestricted, None).await;
        let observed = baseline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("the healthy probe's exit becomes the baseline");
        assert_eq!(observed.ip, exit(7), "the exit refreshes the baseline");
        assert!(!observed.stale);
        let script = lock(&state);
        assert!(
            script.switch_calls.is_empty(),
            "no switch on a healthy tunnel"
        );
        assert_eq!(script.probe_calls, vec![(10, 11)], "only the active link");
        assert!(
            script
                .logs
                .iter()
                .any(|(_, m)| m.contains("tunnel is healthy")),
            "{:?}",
            script.logs
        );
    }

    #[tokio::test]
    async fn a_policy_violating_candidate_is_skipped_for_a_permitted_one() {
        let mut script = Script::new();
        script.checks.extend([true, true]);
        script
            .reports
            .extend([failed_report(), ok_report(20), ok_report(30)]);
        script.identities.extend([identity("US"), identity("RU")]);
        script.windows.push_back((
            vec![
                candidate(20, 21, Some(exit(20))),
                candidate(30, 31, Some(exit(30))),
            ],
            2,
        ));
        script.switches.push_back(SwitchOutcome::Up);
        let baseline = ObservedExit {
            ip: exit(1),
            identity: identity("RU"),
            stale: false,
        };
        let (state, baseline) = run(script, SwitchPolicy::SameCountry, Some(baseline)).await;
        let _ = baseline;
        let script = lock(&state);
        assert_eq!(
            script.switch_calls,
            vec![(30, 31, 0)],
            "the violating candidate is never switched to"
        );
        assert!(
            script
                .logs
                .iter()
                .any(|(_, m)| m.contains("rejected by policy")),
            "{:?}",
            script.logs
        );
        assert_eq!(
            script.saved,
            vec![2],
            "the settled window advances the cursor"
        );
    }

    #[tokio::test]
    async fn an_unhealthy_new_link_falls_through_to_the_next_candidate() {
        let mut script = Script::new();
        // Round checks, then the post-switch health rounds: the first `Up`
        // still fails its check, the second passes.
        script.checks.extend([true, true, true, false]);
        script
            .reports
            .extend([failed_report(), ok_report(20), ok_report(30), ok_report(40)]);
        script.windows.push_back((
            vec![
                candidate(20, 21, None),
                candidate(30, 31, None),
                candidate(40, 41, None),
            ],
            3,
        ));
        script
            .switches
            .extend([SwitchOutcome::Down, SwitchOutcome::Up, SwitchOutcome::Up]);
        let (state, _baseline) = run(script, SwitchPolicy::Unrestricted, None).await;
        let script = lock(&state);
        assert_eq!(
            script.switch_calls,
            vec![(20, 21, 0), (30, 31, 0), (40, 41, 0)],
            "a switch that comes up on an unhealthy link is retried with the next candidate"
        );
    }

    #[tokio::test]
    async fn a_user_session_change_aborts_the_round_before_any_probe() {
        let mut script = Script::new();
        script.checks.push_back(true);
        script.changed.push_back(true);
        let (state, _baseline) = run(script, SwitchPolicy::Unrestricted, None).await;
        let script = lock(&state);
        assert!(script.probe_calls.is_empty(), "no candidate was probed");
        assert_eq!(script.switch_calls.len(), 0, "no switch was requested");
    }

    #[tokio::test]
    async fn a_candidate_without_an_observed_exit_is_skipped() {
        let mut script = Script::new();
        script.checks.extend([true, true]);
        script.reports.push_back(failed_report());
        script.reports.push_back(ProbeReport {
            ok: true,
            exit: None,
            error: None,
        });
        script.windows.push_back((vec![candidate(20, 21, None)], 1));
        let (state, _baseline) = run(script, SwitchPolicy::Unrestricted, None).await;
        let script = lock(&state);
        assert_eq!(script.switch_calls.len(), 0);
        assert!(
            script
                .logs
                .iter()
                .any(|(_, m)| m.contains("no exit IP observed")),
            "{:?}",
            script.logs
        );
    }
}
