use std::time::Duration;

use leas_db::models::EndpointId;
use leas_native::capability;

use super::native_connect;

use crate::AppState;
use crate::try_send_or_warn;
use crate::types::CoreEvent;

/// How long a new session waits for the previous session task to finish its
/// teardown before it binds its own listeners.
///
/// AGENTS.md decision 3 — one core at a time, the in-process server included:
/// the stop signal only *asks* the previous session to stop, so a new session
/// that does not wait binds onto still-held ports (EADDRINUSE) and races the
/// old task's closing `Disconnected`.
const PREV_SESSION_TEARDOWN: Duration = Duration::from_secs(5);

/// How long `disconnect` lets the session task run its own teardown
/// (`server.shutdown()` + `Disconnected`) before aborting it.
const DISCONNECT_TEARDOWN: Duration = Duration::from_secs(3);

/// Connect to a profile by starting the appropriate core (xray-core or sing-box).
/// Connect to a profile, enforcing the activation gate (spec D10).
pub fn connect_to_profile(state: &mut AppState, endpoint_id: i64) {
    connect_to_profile_with_gate(state, endpoint_id, true);
}

/// Connect the EXACT link a fresh probe just verified.
///
/// The probe's success plus exit IP is the gate evidence, so the gate is not
/// re-run (spec D11) — a second test would be a second observation of the same
/// claim. The link is addressed explicitly: resolving `active_protocol()` here
/// could connect a DIFFERENT (unverified, possibly purged) link if the
/// endpoint's selection changed while the probe ran.
pub async fn connect_verified_link(state: &mut AppState, endpoint_id: i64, protocol_id: i64) {
    // The verification finished a USER intent: any Heartbeat switch that
    // started meanwhile is stale, and this session is the user's.
    *state
        .heartbeat
        .pending_switch
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    state
        .heartbeat
        .generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ids = [leas_db::models::EndpointId::new(endpoint_id)];
    let Ok(rows) = state
        .db
        .load_page_projection(&ids, leas_linkstate::LinkDomain::All)
        .await
    else {
        state.log_trace("error", "tui::ops::connect", "Verified link load failed");
        return;
    };
    let Some(row) = rows.into_iter().next() else {
        state.log_trace(
            "error",
            "tui::ops::connect",
            "Verified endpoint row is gone",
        );
        return;
    };
    let pid = leas_db::models::ProtocolId::new(protocol_id);
    let Some(protocol) = row.protocols.get(&pid) else {
        state.log_trace(
            "error",
            "tui::ops::connect",
            "Verified protocol row is gone",
        );
        return;
    };
    if row
        .links
        .iter()
        .find(|l| l.protocol_id == pid)
        .is_none_or(|link| {
            crate::ops::heartbeat::activation_of(link) == crate::ops::heartbeat::Activation::Refuse
        })
    {
        state.log_trace(
            "warn",
            "tui::ops::connect",
            "Verified link refused: it carries a purge verdict",
        );
        return;
    }
    let proto_kind = protocol.proto_kind;
    let endpoint = row.endpoint;
    let addresses = row.resolved_ips;
    connect_selected(state, endpoint, addresses, pid, proto_kind);
}

fn connect_to_profile_with_gate(state: &mut AppState, endpoint_id: i64, enforce_gate: bool) {
    if enforce_gate {
        // A newer connect intent supersedes an older pending verification:
        // otherwise the older probe's success would auto-connect a link the
        // user already navigated away from. The intent also bumps the USER
        // generation, aborting a Heartbeat round that was about to switch —
        // even when a connect is already in flight and this call returns.
        state.heartbeat.pending_activation.clear();
        *state
            .heartbeat
            .pending_switch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        state
            .heartbeat
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    if state.connecting {
        return;
    }
    if enforce_gate
        && let Some(row) = state
            .endpoints
            .iter()
            .find(|r| r.endpoint.id.get() == endpoint_id)
        && let Some((link, _)) = row.active_protocol()
    {
        match crate::ops::heartbeat::activation_of(link) {
            crate::ops::heartbeat::Activation::Ready => {}
            crate::ops::heartbeat::Activation::Refuse => {
                state.log_trace(
                    "warn",
                    "tui::ops::connect",
                    "Activation refused: this link carries a purge verdict",
                );
                return;
            }
            crate::ops::heartbeat::Activation::Verify => {
                // Verify-then-connect: one Real Test through the link. Its
                // result resumes the connect (the event handler owns that).
                let protocol_id = link.protocol_id.get();
                state.log_trace(
                    "info",
                    "tui::ops::connect",
                    "Activation needs a successful Real Test first",
                );
                // Register only when a probe actually started, or when a
                // RealPing already in flight will report for this pair. A
                // stale entry would let an unrelated later success connect.
                let started = crate::ops::ping::start_real_ping(state, endpoint_id, protocol_id);
                let real_in_flight = state
                    .testing_details
                    .get(&(endpoint_id, protocol_id))
                    .is_some_and(|kind| *kind == leas_core::speed_test::TestType::RealPing);
                if started || real_in_flight {
                    state
                        .heartbeat
                        .pending_activation
                        .insert((endpoint_id, protocol_id));
                } else {
                    state.log_trace(
                        "warn",
                        "tui::ops::connect",
                        "Activation refused: a probe for this link is already running",
                    );
                }
                return;
            }
        }
    }

    let (endpoint, addresses, protocol_id, proto_kind) = {
        let Some(row) = state
            .endpoints
            .iter()
            .find(|r| r.endpoint.id.get() == endpoint_id)
        else {
            state.log_trace(
                "error",
                "tui::ops::connect",
                "Profile not found for connection",
            );
            return;
        };
        let Some((link, protocol)) = row.active_protocol() else {
            // T8+9: linkless endpoints are valid rows — nothing to connect.
            state.log_trace(
                "error",
                "tui::ops::connect",
                "Endpoint has no protocol links to connect",
            );
            return;
        };
        (
            row.endpoint.clone(),
            row.resolved_ips.clone(),
            link.protocol_id,
            protocol.proto_kind,
        )
    };
    if state.core_event_tx.is_none() {
        state.log_trace(
            "error",
            "tui::ops::connect",
            "Core event channel not initialized",
        );
        return;
    }
    connect_selected(state, endpoint, addresses, protocol_id, proto_kind);
}

/// Start the session for an EXPLICIT link, bypassing the page lookup.
///
/// Two callers need this: the normal connect path (after the gate and the
/// active-link resolution) and Heartbeat's switch, whose candidate may live
/// outside the loaded page — the page is a ≤200-row window, not the feed.
pub(crate) fn connect_selected(
    state: &mut AppState,
    endpoint: leas_db::models::Endpoint,
    addresses: Vec<std::net::IpAddr>,
    protocol_id: leas_db::models::ProtocolId,
    proto_kind: leas_proto::proto_spec::ProtocolKind,
) {
    let endpoint_id = endpoint.id.get();

    // If already connected/disconnecting, send stop signal first
    if let Some(tx) = state.disconnect_tx.take() {
        let _ = tx.send(());
    }

    // Create disconnect signal channel
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    state.disconnect_tx = Some(stop_tx);
    state.connecting = true;
    state.connected_protocol_id = Some(endpoint_id);
    state.pending_link_alive = Some((protocol_id.get(), endpoint_id));
    state.connection_error = None;

    // Deferred-resolution trigger: connect does real networking, so resolve
    // the inbound host now (force — bypasses the TTL cache).
    crate::ops::enrich::spawn_dns_resolve(state, endpoint.id.get(), true);

    // "Last Used" = connect initiation: DB write + in-memory row so the
    // sub-table refreshes without a reload. Only `last_used_at` moves here —
    // initiation is INTENT, not proof. The liveness stamp (`last_seen_at`)
    // waits for `CoreEvent::Connected` (spec 2026-11-23 T11).
    let now = leas_db::models::now_epoch();
    let lu_endpoint_id = EndpointId::new(endpoint.id.get());
    let lu_db = state.db.clone();
    tokio::spawn(async move {
        if let Err(e) = lu_db
            .update_last_used(protocol_id, lu_endpoint_id, now)
            .await
        {
            tracing::warn!(target: "tui::ops::connect", "update_last_used failed: {e}");
        }
    });
    if let Some(r) = state
        .endpoints
        .iter_mut()
        .find(|r| r.endpoint.id == endpoint.id)
        && let Some(link) = r.links.iter_mut().find(|l| l.protocol_id == protocol_id)
    {
        link.last_used_at = Some(now);
    }
    let tx = if let Some(tx) = &state.core_event_tx {
        tx.clone()
    } else {
        state.connecting = false;
        state.log_trace(
            "error",
            "tui::ops::connect",
            "Core event channel not initialized",
        );
        return;
    };

    // The native session binds the configured mixed inbound.
    let param_listen = state.config.inbound.listen.clone();
    let param_local_port = state.config.inbound.local_port();
    let route_inputs = crate::ops::geodata::RouteInputs::from_state(state);

    // Session log sink (native telemetry writes the heed store).
    let state_log_sender = state.log_sender_tx.clone();
    let sniffer_visible = std::sync::Arc::clone(&state.sniffer_visible);

    // One core at a time: hand the previous session's task to the new one so it
    // can wait out that teardown before binding its own listeners.
    let db = state.db.clone();
    let mux_config = state.config.mux.clone();
    let allow_non_loopback = state.config.inbound.allow_non_loopback;
    let state_max_connections = state
        .config
        .inbound
        .max_connections
        .unwrap_or(leas_native::inbound::DEFAULT_MAX_CONNECTIONS);
    let prev_task = state.core_task_handle.take();
    let handle = tokio::spawn(async move {
        // 0a. Wait out the previous session's teardown — the stop signal above
        //     only asked it to stop. A wedged task is aborted so its listeners
        //     are released either way.
        if let Some(mut prev) = prev_task
            && tokio::time::timeout(PREV_SESSION_TEARDOWN, &mut prev)
                .await
                .is_err()
        {
            tracing::warn!(
                target: "tui::ops::connect",
                secs = PREV_SESSION_TEARDOWN.as_secs(),
                "previous core session did not finish teardown; aborting it"
            );
            prev.abort();
        }
        // Cancelled while waiting (disconnect, or another connect took over):
        // bind nothing. This session never emitted `Connected`, so it must not
        // emit `Disconnected` either.
        if stop_rx.try_recv().is_ok() {
            return;
        }

        // 0b. Load the Protocol row with config included (the EndpointRow
        //     list ships unloaded deferred JSON).
        let protocol = match crate::state::load_protocol_with_config(&db, protocol_id).await {
            Ok(Some(p)) => p,
            Ok(None) => {
                try_send_or_warn(
                    &tx,
                    CoreEvent::Error("Protocol row not found for connection".to_string()),
                    "protocol_not_found",
                );
                return;
            }
            Err(e) => {
                try_send_or_warn(
                    &tx,
                    CoreEvent::Error(format!("Failed to load protocol: {e}")),
                    "protocol_load_error",
                );
                return;
            }
        };
        // Unsupported rows stay visible and refuse with the capability
        // reason (D16) instead of falling back to a subprocess core.
        if let Some(reason) = capability::support_reason(proto_kind, &protocol.config.get().0) {
            try_send_or_warn(
                &tx,
                CoreEvent::Error(reason.into_owned()),
                "unsupported_profile",
            );
            return;
        }

        // 0c. The shared routing engine (fail closed: no rules -> error).
        let engine = match crate::ops::geodata::engine_for_connect(&route_inputs).await {
            Ok(engine) => engine,
            Err(error) => {
                try_send_or_warn(
                    &tx,
                    CoreEvent::Error(format!("Routing rules failed to compile: {error}")),
                    "routing_engine_error",
                );
                return;
            }
        };

        native_connect::run_native_session(
            &param_listen,
            param_local_port,
            &endpoint,
            &addresses,
            &protocol,
            &tx,
            &state_log_sender,
            stop_rx,
            protocol_id.get(),
            engine,
            &mux_config,
            allow_non_loopback,
            state_max_connections,
            sniffer_visible,
        )
        .await;
    });
    state.core_task_handle = Some(handle);
}

/// Disconnect the currently running core.
pub fn disconnect(state: &mut AppState) {
    // A user stop cancels a Heartbeat switch in flight: it owns the pending
    // flag, so clearing it here makes the switch's session events count as
    // user actions and bump the generation.
    *state
        .heartbeat
        .pending_switch
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    disconnect_inner(state, false);
}

/// The Heartbeat switch's own teardown: attributes the session events to the
/// switch (no USER generation bump) instead of cancelling itself.
pub(crate) fn disconnect_for_switch(state: &mut AppState) {
    disconnect_inner(state, true);
}

fn disconnect_inner(state: &mut AppState, switch_owned: bool) {
    // Flush the final traffic delta: a poller tick landing just before the
    // stop can still sit in the event channel, unprocessed (the event loop
    // drains once per frame). Accumulate those deltas into the owning link
    // and persist the final row state once. Traffic since the last poll tick
    // (≤ one native poll interval) was never captured as an
    // event and is dropped by design; the T21 handler already persisted
    // every processed tick, so the row is current as of the last tick.
    let flushed = crate::ops::events::drain_pending_stats_updates(state);
    if !flushed.is_empty() {
        // Stage, don't commit: the traffic group is written by the flush task
        // (one transaction per window), and the UI task never waits on it.
        for link in &flushed {
            state.link_stage.stage(link, leas_db::LinkGroups::TRAFFIC);
        }
        // `disconnect` is synchronous, so the flush is spawned (as the old
        // per-row writes were) — but it is now one transaction, not N.
        let writer = std::sync::Arc::clone(&state.link_stage);
        tokio::spawn(async move {
            if let Err(e) = writer.flush().await {
                tracing::warn!(target: "tui::ops::connect", "final stats flush failed: {e}");
            }
        });
    }
    if let Some(tx) = state.disconnect_tx.take() {
        let _ = tx.send(());
    }
    if let Some(mut handle) = state.core_task_handle.take() {
        // Let the session task run its own teardown — the native core's
        // `server.shutdown()` and the closing `Disconnected` live there — and
        // abort only a wedged one. The waiter replaces the handle so a
        // following connect still serializes on this teardown (those listeners
        // must be gone before new ones bind), while the UI thread returns now.
        state.core_task_handle = Some(tokio::spawn(async move {
            if tokio::time::timeout(DISCONNECT_TEARDOWN, &mut handle)
                .await
                .is_err()
            {
                tracing::warn!(
                    target: "tui::ops::connect",
                    secs = DISCONNECT_TEARDOWN.as_secs(),
                    "core session did not stop in time; aborting it"
                );
                handle.abort();
            }
        }));
    }
    state.connected = false;
    state.live_proxy.clear();
    state.heartbeat.pending_activation.clear();
    // A user stop disarms Heartbeat even if the session task swallows its own
    // Disconnected: publish, clear the active pair and the baseline. The
    // generation counts USER actions only, so Heartbeat's own switch
    // teardown (pending_switch set) must not bump it.
    let _ = state.heartbeat.connected.send_replace(false);
    *state
        .heartbeat
        .active
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    *state
        .heartbeat
        .baseline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    *state
        .heartbeat
        .hint
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    if !switch_owned {
        state
            .heartbeat
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    state.connected_protocol_id = None;
    state.connected_link = None;
    state.pending_link_alive = None;
    state.connecting = false;
    // Session state: drop the error marker and the actions-log traffic
    // deltas so a disconnected session renders as "Disconnected", never as a
    // stale error or a frozen traffic segment.
    state.connection_error = None;
    state.current_traffic_up = 0;
    state.current_traffic_down = 0;
    state.log_trace("info", "core::process", "Disconnected");
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use leas_config::AppConfig;
    use leas_db::models::{
        ErrorInfo, Latency, ProfileErr, ProfileStats, ProtocolId, Security, Transport,
    };
    use leas_proto::proto_spec::{
        PlaceholderConfig, ProtocolConfig, ProtocolKind, SecurityType, TransportType,
    };
    use toasty::Deferred;

    use crate::ops::profiles::test_support::fake_row;

    use super::*;

    /// A `Protocol` row whose config is a placeholder (`Redirect`): the
    /// `ConfigBuilder::build` outbound injection errors on BOTH cores, so a
    /// connect attempt fails deterministically at config build — before any
    /// binary lookup or core start.
    fn placeholder_protocol(id: i64) -> leas_db::models::Protocol {
        let settings = serde_json::json!({
            "protocol_settings": {"password": "sekrit"},
            "stream_settings": {},
        });
        leas_db::models::Protocol {
            testability: 2,
            reason_code: None,
            id: ProtocolId::new(id),
            sig: id,
            proto_kind: ProtocolKind::Redirect,
            transport: Transport {
                r#type: TransportType::Tcp,
            },
            security: Security {
                r#type: SecurityType::None,
                sni: None,
                fp: None,
                insecure: None,
            },
            config: Deferred::from(leas_db::codec::Bin(ProtocolConfig::Redirect(
                PlaceholderConfig::new(
                    "redirect".to_string(),
                    serde_json::to_vec(&settings).unwrap(),
                ),
            ))),
            created_at: 0,
            links: Deferred::default(),
        }
    }

    async fn read_link(
        db: &leas_db::Database,
        protocol_id: i64,
        endpoint_id: i64,
    ) -> Option<ProfileStats> {
        let mut conn = db.connection().await.unwrap();
        ProfileStats::filter_by_protocol_id_and_endpoint_id(
            ProtocolId::new(protocol_id),
            leas_db::models::EndpointId::new(endpoint_id),
        )
        .first()
        .exec(&mut conn)
        .await
        .unwrap()
    }

    /// An untested link is NOT connected directly: the gate starts one Real
    /// Test and records the pair, and the result handler resumes the connect
    /// (spec D10). No session may start before that result.
    #[tokio::test]
    async fn an_untested_link_is_verified_before_it_connects() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            leas_db::Database::open(dir.path().join("t.db"))
                .await
                .unwrap(),
        );
        let mut row = fake_row(100, "h100.example", 1);
        let pid = row.links[0].protocol_id;
        row.protocols.insert(pid, placeholder_protocol(pid.get()));
        db.upsert_endpoint(&row.endpoint).await.unwrap();
        db.upsert_protocol(row.protocols.get(&pid).unwrap())
            .await
            .unwrap();
        db.upsert_link(&row.links[0]).await.unwrap();

        let mut state = crate::AppState::new(db, AppConfig::default()).await;
        state.endpoints = vec![row];
        state.selected_index = 0;

        state.connect_to_profile(100);
        let key = (100, pid.get());
        assert!(
            state.heartbeat.pending_activation.contains(&key),
            "the gate must remember the pair until its probe reports"
        );
        assert!(
            state.testing_profiles.contains(&key),
            "the gate starts exactly one probe, through the normal path"
        );
        assert!(!state.connecting, "no session starts before verification");
        assert!(state.connected_protocol_id.is_none());
    }

    #[tokio::test]
    async fn connect_failure_placeholder_errors_without_touching_markers() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            leas_db::Database::open(dir.path().join("t.db"))
                .await
                .unwrap(),
        );
        // Endpoint row with one link (protocol id 100); its protocol config
        // is a placeholder so `ConfigBuilder::build` errors on either core.
        let mut row = fake_row(100, "h100.example", 1);
        let pid = row.links[0].protocol_id;
        row.protocols.insert(pid, placeholder_protocol(pid.get()));
        // Pre-existing latency + error markers must survive a connect failure
        // (a failed connect is NOT a ping — no markers written). The link is
        // activatable (a real probe succeeded and an exit was observed, spec
        // D10) so the test still reaches the build failure it is about.
        let link = &mut row.links[0];
        link.latency = Latency::real_with_ip(42, Some("203.0.113.9".to_string()));
        link.stab_mask = 1;
        link.stab_len = 1;
        link.error = Some(ErrorInfo {
            kind: ProfileErr::Fast,
            text: "previous failure".to_string(),
            stage: None,
            cause: None,
        });
        let traffic_before = link.traffic;
        // Persist rows: the connect task's `load_protocol_with_config` reads
        // the Protocol row (with config) from the DB.
        db.upsert_endpoint(&row.endpoint).await.unwrap();
        db.upsert_protocol(row.protocols.get(&pid).unwrap())
            .await
            .unwrap();
        db.upsert_link(&row.links[0]).await.unwrap();

        // AppState over the SAME database the rows were persisted to (the
        // connect task reads the Protocol row back from `state.db`).
        let mut state = crate::AppState::new(db, AppConfig::default()).await;
        state.endpoints = vec![row];
        state.filter_cache_valid.set(false);
        state.selected_index = 0;
        let seen_before = read_link(&state.db, pid.get(), 100)
            .await
            .expect("seeded link")
            .last_seen_at;
        state.connect_to_profile(100);

        // Connect initiation bookkeeping: `connecting` in flight, the
        // connected endpoint registered, and last_used/last_seen patched
        // in-memory (mirrors the persisted write).
        assert!(state.connecting, "connecting flag set during connect");
        assert_eq!(state.connected_protocol_id, Some(100));
        let link = &state.endpoints[0].links[0];
        let _used_at = link
            .last_used_at
            .expect("in-memory last_used_at set at initiation");
        assert_eq!(
            link.last_seen_at, seen_before,
            "initiation is intent: the liveness clock must not move"
        );
        assert_eq!(
            state.pending_link_alive,
            Some((pid.get(), 100)),
            "the proof target is remembered until the session reports Connected"
        );

        // Drain until the connect task's error event lands (config build
        // fails on the placeholder before any binary lookup or core start).
        for _ in 0..200 {
            let _ = state.poll_core_events().await;
            if state.connection_error.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let err = state
            .connection_error
            .clone()
            .expect("connect failure surfaced as an event");
        assert!(
            err.contains("no native implementation for this protocol kind"),
            "got: {err}"
        );
        assert!(!state.connecting, "connecting cleared by the error event");
        assert!(!state.connected);
        assert_eq!(state.connected_protocol_id, None);

        // Failure surfaced as an event ONLY: latency/error markers and the
        // traffic counters are untouched.
        let link = &state.endpoints[0].links[0];
        assert!(
            link.latency.is_measured(),
            "pre-existing latency marker preserved"
        );
        assert!(link.error.is_some(), "pre-existing error marker preserved");
        assert_eq!(
            link.traffic, traffic_before,
            "connect failure writes no traffic"
        );

        // Persisted consistency: the spawned update_last_used write lands
        // with the same timestamp the in-memory patch used — and it writes
        // ONLY the intent column.
        let mut stored = None;
        for _ in 0..100 {
            stored = read_link(&state.db, pid.get(), 100).await;
            if stored.as_ref().is_some_and(|l| l.last_used_at.is_some()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stored = stored.expect("link persisted");
        let stored_used = stored.last_used_at.expect("last_used_at persisted");
        assert_eq!(
            stored.last_seen_at, seen_before,
            "the DB write leaves the liveness clock alone until a build succeeds"
        );
        assert_eq!(
            state.endpoints[0].links[0].last_used_at,
            Some(stored_used),
            "in-memory and persisted timestamps agree"
        );
    }

    #[tokio::test]
    async fn disconnect_flushes_pending_stats_and_clears_session_state() {
        let mut state =
            crate::ops::profiles::test_support::test_state(vec![fake_row(100, "h100.example", 1)])
                .await;
        let endpoint = state.endpoints[0].endpoint.clone();
        state.db.upsert_endpoint(&endpoint).await.unwrap();
        state
            .db
            .upsert_protocol(&crate::ops::profiles::leas_db_helper::vless_protocol(
                10_000,
            ))
            .await
            .unwrap();
        // Isolate from the startup channels (whitelist load, auto-update):
        // replace the rx so only this test can feed events — deterministic.
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        state.core_event_rx = Some(rx);
        state.connected = true;
        state.connected_protocol_id = Some(100);
        // The resident session pair the traffic gate reads (endpoint 100 owns
        // protocol 10_000 in this fixture).
        state.connected_link = Some((10_000, 100));
        state.current_traffic_up = 42;
        state.current_traffic_down = 84;
        state.connection_error = Some("stale error".to_string());

        // A poller tick in flight when disconnect is pressed: the delta must
        // be flushed into the link (in-memory + persisted), not lost with
        // the task abort. fake_row's link protocol id is id*100 = 10_000.
        tx.send(CoreEvent::StatsUpdate {
            protocol_id: 10_000,
            today_up: 10,
            today_down: 20,
            total_up: 10,
            total_down: 20,
        })
        .await
        .unwrap();

        state.disconnect();

        // Pollers stopped: the stop signal was consumed. No session task was
        // registered in this test, so there is nothing left to wait on.
        assert!(state.disconnect_tx.is_none(), "stop signal consumed");
        assert!(
            state.core_task_handle.is_none(),
            "no session task to tear down"
        );
        // Session state cleared.
        assert!(!state.connected);
        assert_eq!(state.connected_protocol_id, None);
        assert!(!state.connecting);
        assert_eq!(state.connection_error, None, "stale error cleared");
        assert_eq!(state.current_traffic_up, 0, "actions-log traffic reset");
        assert_eq!(state.current_traffic_down, 0);
        // The in-flight delta was flushed into the link in-memory.
        let link = &state.endpoints[0].links[0];
        assert_eq!(link.traffic.today_up, 10);
        assert_eq!(link.traffic.today_down, 20);
        assert_eq!(link.traffic.total_up, 10);
        assert_eq!(link.traffic.total_down, 20);
        // ... and persisted by the spawned flush.
        let mut stored = None;
        for _ in 0..100 {
            stored = read_link(&state.db, 10_000, 100).await;
            if stored.as_ref().is_some_and(|l| l.traffic.total_up >= 10) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stored = stored.expect("link persisted");
        assert_eq!(stored.traffic.total_up, 10);
        assert_eq!(stored.traffic.total_down, 20);
        // Disconnect left no stragglers: draining the channel post-disconnect
        // finds nothing (the flush consumed the pending tick).
        assert!(!state.poll_core_events().await);
    }

    /// `disconnect` fires the stop signal and then lets the session task run
    /// its own teardown (for the native core, `server.shutdown()` and the
    /// closing `Disconnected` live there) — never an immediate abort, and never
    /// a blocked UI thread. The bounded waiter it leaves behind is what the
    /// next connect serializes on.
    #[tokio::test]
    async fn disconnect_lets_the_session_task_run_its_own_teardown() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut state =
            crate::ops::profiles::test_support::test_state(vec![fake_row(100, "h100.example", 1)])
                .await;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        // `release` stands in for a teardown that takes a while: the task
        // cannot finish until this test allows it, so "did the tail run?" is
        // decided by ordering instead of by a sleep.
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let torn_down = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&torn_down);
        state.disconnect_tx = Some(stop_tx);
        state.core_task_handle = Some(tokio::spawn(async move {
            stop_rx.await.expect("stop signal delivered by disconnect");
            let _ = release_rx.await;
            flag.store(true, Ordering::SeqCst);
        }));

        state.disconnect();

        assert!(
            !torn_down.load(Ordering::SeqCst),
            "disconnect returns before the teardown finishes (the UI thread never blocks)"
        );
        let waiter = state
            .core_task_handle
            .take()
            .expect("the bounded teardown waiter is kept for the next session");
        release_tx
            .send(())
            .expect("teardown still running, not aborted");
        waiter.await.expect("waiter joins cleanly");
        assert!(
            torn_down.load(Ordering::SeqCst),
            "the session task ran its own tail instead of being aborted"
        );
    }
}
