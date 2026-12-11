//! The batch `Speed Test (Successful)`: download a test file through each
//! successful link's own tunnel and persist the peak throughput.
//!
//! Modelled on `Fill Exit IPs` (`ping.rs::run_fill_exit_ips`): its own meters,
//! its own walk of one batch target, and `CoreEvent::BatchEnded` as its
//! terminal event — but where the fill fetches an exit IP, this runs a
//! streaming download (`ping_native::speed_ping`). A failed download is
//! categorized for the batch histogram ONLY: it never marks or purges a link —
//! a target the exit cannot reach says nothing about the config, and a slow
//! exit is not a dead one.
//!
//! The download rides the row's OWN native tunnel (dial → security → transport
//! → protocol), not the local SOCKS5 inbound: no loopback hop in the
//! measurement, and no need for the connected core.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use leas_core::speed_test::TestType;
use leas_db::Database;
use leas_db::models::Endpoint;
use tokio::sync::{Semaphore, mpsc};

use crate::AppState;
use crate::ops::ping_native::{self, NativeSpeedReq, ProbeClass};
use crate::try_send_or_warn;
use crate::types::{BatchMeters, CoreEvent};

/// Start the batch speed test over `scope`.
pub fn start_speed_test_batch(state: &mut AppState, target: leas_linkstate::BatchTarget) {
    // Its own slot, exactly like the fill: a batch running at the same time
    // would fight this one for the single bar.
    if state.batch_progress.is_some() || state.fill_progress.is_some() {
        state.log_trace("warn", "tui::ops::speed_test", "A batch is already running");
        return;
    }
    state.speed_test_stop.store(false, Ordering::Relaxed);
    let Some(tx) = state.core_event_tx.clone() else {
        return;
    };
    let db = state.db.clone();
    let writer = state.link_stage.clone();
    let stop = state.speed_test_stop.clone();
    let speed = &state.config.speed_test;
    let timeout = *speed.real_ping_timeout_secs;
    let transport_timeout = *speed.tcp_timeout_secs;
    let max_duration = *speed.speed_test_max_duration;
    let min_duration = *speed.speed_test_min_duration;
    let min_bytes = speed.speed_test_min_bytes;
    let retries = speed.speed_test_retries;
    let speed_url = speed.speed_test_url.clone();
    let concurrency = speed.speed_test_concurrency.max(1);
    let meters = Arc::new(BatchMeters::default());
    state.batch_progress = Some(Arc::clone(&meters));
    tokio::spawn(run_speed_batch(SpeedBatchParams {
        db,
        writer,
        tx,
        stop,
        meters,
        target,
        timeout,
        transport_timeout,
        max_duration,
        min_duration,
        min_bytes,
        retries,
        speed_url,
        concurrency,
    }));
}

struct SpeedBatchParams {
    db: Arc<Database>,
    writer: Arc<leas_db::WriteBehind<leas_db::LinkSpec>>,
    tx: mpsc::Sender<CoreEvent>,
    stop: Arc<AtomicBool>,
    meters: Arc<BatchMeters>,
    target: leas_linkstate::BatchTarget,
    timeout: Duration,
    transport_timeout: Duration,
    max_duration: Duration,
    min_duration: Duration,
    min_bytes: u64,
    retries: u32,
    speed_url: String,
    concurrency: usize,
}

/// Run the batch: plan the scope's links once, then download through each
/// link's own tunnel under a bounded semaphore.
async fn run_speed_batch(params: SpeedBatchParams) {
    let SpeedBatchParams {
        db,
        writer,
        tx,
        stop,
        meters,
        target,
        timeout,
        transport_timeout,
        max_duration,
        min_duration,
        min_bytes,
        retries,
        speed_url,
        concurrency,
    } = params;
    // The scope's endpoints, walked one projection page at a time: the frozen
    // id set is read once (the scope predicate reads `rank_bin`, which this
    // very batch rewrites as its results land), and each page is dispatched
    // and dropped (issue 097). "Successful" is `rank_proven` (a success
    // anywhere in the last 16 real samples), so it keeps servers that died
    // since — but a download test needs a CURRENT success: the row must carry
    // no marker and a measured real delay.
    let mut walk = crate::ops::ping::FeedPageWalk::new(
        Arc::clone(&db),
        target,
        crate::ops::profiles::PROFILES_PAGE_SIZE,
    );
    let mut planned = 0u32;
    let mut skipped = 0u32;
    let failed = Arc::new(AtomicU32::new(0));
    let failed_classes: Arc<parking_lot::Mutex<std::collections::BTreeMap<ProbeClass, u32>>> =
        Arc::new(parking_lot::Mutex::new(std::collections::BTreeMap::new()));
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut tasks = tokio::task::JoinSet::new();
    'walk: loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let rows = match walk.next_page().await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(target: "tui::ops::speed_test", "speed batch: plan failed: {e}");
                break;
            }
        };
        let Some(rows) = rows else { break };
        for row in &rows {
            // One `Arc` per endpoint, shared by every link of that endpoint —
            // not one clone per link (issue 097).
            let endpoint: Arc<Endpoint> = Arc::new(row.endpoint.clone());
            let addresses: Arc<[std::net::IpAddr]> = row.resolved_ips.clone().into();
            for link in &row.links {
                if !(link.error.is_none() && link.latency.real_delay.is_some()) {
                    skipped += 1;
                    continue;
                }
                // Take the permit BEFORE spawning, exactly like the batch's
                // `dispatch_fast_link`: a permit acquired inside the task
                // bounds running probes, not the queued plan (issue 097).
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break 'walk;
                };
                if stop.load(Ordering::Relaxed) {
                    break 'walk;
                }
                let db = Arc::clone(&db);
                let writer = Arc::clone(&writer);
                let tx = tx.clone();
                let stop = Arc::clone(&stop);
                let failed_classes = Arc::clone(&failed_classes);
                let failed = Arc::clone(&failed);
                let meters = Arc::clone(&meters);
                let speed_url = speed_url.clone();
                let link = link.clone();
                let endpoint = Arc::clone(&endpoint);
                let addresses = Arc::clone(&addresses);
                planned += 1;
                meters.main.total.fetch_add(1, Ordering::Relaxed);
                tasks.spawn(async move {
                    let _permit = permit;
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let failed_class = run_one_speed_probe(
                        &db,
                        &tx,
                        &writer,
                        &link,
                        &endpoint,
                        &addresses,
                        &speed_url,
                        timeout,
                        transport_timeout,
                        max_duration,
                        min_duration,
                        min_bytes,
                        retries,
                    )
                    .await;
                    if let Some(class) = failed_class {
                        failed.fetch_add(1, Ordering::Relaxed);
                        *failed_classes.lock().entry(class).or_default() += 1;
                    }
                    meters.main.done.fetch_add(1, Ordering::Relaxed);
                });
                // Completed handles are reaped as the walk goes: only the
                // in-flight ones (bounded by the permit) stay in the set.
                while tasks.try_join_next().is_some() {}
            }
        }
    }
    while tasks.join_next().await.is_some() {}
    tracing::info!(
        target: "tui::ops::speed_test",
        "speed batch: {planned} planned link(s) currently successful, {skipped} skipped",
    );
    // The writer flushes the staged rows; the terminal event closes the bar.
    let _ = writer.flush().await;
    let done = meters.main.done.load(Ordering::Relaxed);
    let failed_count = failed.load(Ordering::Relaxed);
    let _ = tx.try_send(CoreEvent::BatchEnded);
    let histogram = {
        let map = failed_classes.lock();
        let parts: Vec<String> = map
            .iter()
            .map(|(class, n)| format!("{}={n}", class.label()))
            .collect();
        drop(map);
        if parts.is_empty() {
            String::new()
        } else {
            format!(" [{}]", parts.join(" "))
        }
    };
    tracing::info!(
        target: "tui::ops::speed_test",
        "speed batch: {done}/{planned} link(s) processed, {} ok, {failed_count} failed{histogram}",
        done.saturating_sub(failed_count),
    );
}

/// Run one link's download speed test. Returns the failure's CLASS on failure
/// (`None` on success) so the batch's summary histogram can count it — the
/// same role `ProbeOutcome.class` plays for the real batch's `probe_fail`.
async fn run_one_speed_probe(
    db: &Arc<Database>,
    tx: &mpsc::Sender<CoreEvent>,
    writer: &Arc<leas_db::WriteBehind<leas_db::LinkSpec>>,
    link: &leas_db::models::ProfileStats,
    endpoint: &Endpoint,
    addresses: &[std::net::IpAddr],
    speed_url: &str,
    timeout: Duration,
    transport_timeout: Duration,
    max_duration: Duration,
    min_duration: Duration,
    min_bytes: u64,
    retries: u32,
) -> Option<ProbeClass> {
    // The protocol row WITH its config — the engine is built from it and the
    // capability gate reads it.
    let Some(protocol) = crate::state::load_protocol_with_config(db, link.protocol_id)
        .await
        .ok()
        .flatten()
    else {
        let outcome = ProbeOutcome::soft_failure("Protocol row not found for speed test");
        let class = outcome.failed_class();
        settle(tx, writer, link, &outcome);
        return class;
    };
    let config = protocol.config.get().0.clone();
    // The config-level capability gate: nothing was dialled, so the text only
    // feeds the batch histogram (settle stages nothing for a failure).
    if let Some(reason) = leas_native::capability::support_reason(protocol.proto_kind, &config) {
        let outcome = ProbeOutcome::soft_failure(crate::ops::ping::untestable_marker_text(&reason));
        let class = outcome.failed_class();
        settle(tx, writer, link, &outcome);
        return class;
    }
    let result = ping_native::speed_ping(
        endpoint,
        addresses,
        &config,
        &NativeSpeedReq {
            speed_url,
            timeout,
            transport_timeout,
            max_duration,
            min_duration,
            min_bytes,
            retries,
        },
    )
    .await;
    let outcome = match result {
        Ok(r) => ProbeOutcome::Ok {
            speed_bps: r.peak_bytes_per_sec.saturating_mul(8),
            transport_ms: r.transport_ms,
            auth_ack: r.auth_ack,
        },
        Err(e) => ProbeOutcome::Failed {
            text: e.text,
            class: e.class,
            transport_ms: e.transport_ms,
            auth_ack: e.auth_ack,
        },
    };
    let class = outcome.failed_class();
    settle(tx, writer, link, &outcome);
    class
}

/// The outcome of one speed probe: the success carries the peak rate, the
/// failure carries the real probe's full taxonomy.
enum ProbeOutcome {
    Ok {
        speed_bps: u64,
        transport_ms: Option<u64>,
        auth_ack: leas_native::protocol::AuthAck,
    },
    Failed {
        text: String,
        class: ProbeClass,
        transport_ms: Option<u64>,
        auth_ack: leas_native::protocol::AuthAck,
    },
}

impl ProbeOutcome {
    /// The failure's class, for the batch's summary histogram; `None` on
    /// success (there is nothing to count).
    const fn failed_class(&self) -> Option<ProbeClass> {
        match self {
            Self::Ok { .. } => None,
            Self::Failed { class, .. } => Some(*class),
        }
    }
    /// A failure that proves nothing (the probe never ran); it is counted in
    /// the batch histogram only.
    fn soft_failure(text: impl Into<String>) -> Self {
        Self::Failed {
            text: text.into(),
            class: ProbeClass::Config,
            transport_ms: None,
            auth_ack: leas_native::protocol::AuthAck::NotApplicable,
        }
    }
}

/// Persist the row and emit the result event — the same two steps the batch's
/// `stage_result`/`emit_result` pair performs, with `TestType::SpeedTest` so
/// `apply_test_result` writes `speed_bps` and clears the verdict on success.
///
/// A FAILED download stages nothing: a speed probe proves the tunnel only when
/// bytes arrive. The verdict columns belong to the real probe, whose marker
/// must survive a target that cannot be reached from the exit.
///
/// `speed_bps` is the peak 1-second-windowed rate in BITS per second (the
/// column's unit); the bytes→bits conversion happens once, in
/// `run_one_speed_probe`, at the engine boundary.
fn settle(
    tx: &mpsc::Sender<CoreEvent>,
    writer: &Arc<leas_db::WriteBehind<leas_db::LinkSpec>>,
    link: &leas_db::models::ProfileStats,
    outcome: &ProbeOutcome,
) {
    let (speed_bps, transport_ms, auth_ack, error) = match outcome {
        ProbeOutcome::Ok {
            speed_bps,
            transport_ms,
            auth_ack,
        } => (Some(*speed_bps), *transport_ms, *auth_ack, None),
        ProbeOutcome::Failed {
            text,
            transport_ms,
            auth_ack,
            ..
        } => (None, *transport_ms, *auth_ack, Some(text.clone())),
    };
    if let ProbeOutcome::Ok { .. } = outcome {
        let mut row = link.clone();
        if let Some(groups) = crate::ops::events::apply_test_result(
            &mut row,
            TestType::SpeedTest,
            None,
            transport_ms,
            speed_bps,
            None,
            None,
            None,
            None,
            Some(auth_ack),
            None,
        ) {
            writer.stage(&row, groups);
        }
    }
    let endpoint_id = link.endpoint_id.get();
    let _ = tx.try_send(CoreEvent::TestTypeUpdate {
        endpoint_id,
        protocol_id: link.protocol_id.get(),
        test_type: TestType::SpeedTest,
    });
    try_send_or_warn(
        tx,
        CoreEvent::SpeedTestResult {
            endpoint_id,
            protocol_id: link.protocol_id.get(),
            test_type: TestType::SpeedTest,
            latency_ms: None,
            transport_ms,
            speed_bps,
            ip_info: None,
            error,
            purge: None,
            marker_kind: None,
            auth_ack: Some(auth_ack),
            failure: None,
        },
        "speed_test_result",
    );
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    /// A failed download is counted, not persisted: nothing is staged for the
    /// row (the Alive scope and the rank law read the marker), while the UI
    /// still hears about the failure through the result event.
    #[tokio::test]
    async fn a_failed_download_stages_no_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            leas_db::Database::open(dir.path().join("speed.db"))
                .await
                .unwrap(),
        );
        let writer: Arc<leas_db::WriteBehind<leas_db::LinkSpec>> =
            leas_db::WriteBehind::new(db, 8, Duration::from_secs(1));
        let link = crate::ops::profiles::test_support::fake_row(1, "h.example", 1)
            .links
            .remove(0);
        let (tx, mut rx) = mpsc::channel(8);

        let outcome = ProbeOutcome::Failed {
            text: "timeout on probe attempt (limit 5s)".to_string(),
            class: ProbeClass::Timeout,
            transport_ms: Some(90),
            auth_ack: leas_native::protocol::AuthAck::NotApplicable,
        };
        settle(&tx, &writer, &link, &outcome);

        assert!(
            writer
                .get(&(
                    link.protocol_id,
                    link.endpoint_id,
                    leas_db::LinkGroups::RESULT
                ))
                .is_none(),
            "a failed download must stage nothing"
        );
        assert_eq!(writer.staged_len(), 0);

        assert!(matches!(
            rx.try_recv(),
            Ok(CoreEvent::TestTypeUpdate {
                test_type: TestType::SpeedTest,
                ..
            })
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(CoreEvent::SpeedTestResult {
                error: Some(_),
                speed_bps: None,
                ..
            })
        ));
    }
}
