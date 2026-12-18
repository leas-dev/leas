//! Normalize every subscription source to a streaming shape.
//!
//! Fetch bytes in bounded chunks, gather complete share-URLs into batches,
//! parse + persist each batch immediately (partial-load semantics — a source
//! dying mid-update keeps everything already stored). One shared pipeline
//! serves both sources: an HTTP subscription ([`HttpSource`]) and a Telegram
//! public channel (`crate::ops::telegram`, which supplies the same byte
//! chunks from its preview pages).

use std::sync::Arc;
use std::time::Duration;

use leas_config::import_export::{ValidationSettings, ValidationSummary};
use leas_db::Database;

use crate::state::ProxyEndpoint;

use std::future::Future;
use std::pin::Pin;

use crate::ops::subscriptions::PERSIST_CHUNK;

///
/// `Err` = the source failed mid-stream (network drop, channel closed, …).
///
/// The import loop treats it as a premature but LEGAL end: everything
/// batched so far is already stored, so the error is logged and the run
/// finishes with partial results instead of being discarded.
pub type SourceBatch = Result<bytes::Bytes, String>;

/// Dial deadline for a subscription fetch.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Idle deadline for ONE body read, reset by every frame the source yields.
///
/// The body outlives any total deadline worth setting (a 26 MB / 170k-URL
/// feed), and this loop persists a batch between two reads, so a total
/// deadline would also bill the consumer's own DB work to the network
/// budget. Kept BELOW the loop's `CHUNK_TIMEOUT` so a stalled body surfaces
/// as the HTTP error (status + context), not as the loop's generic stall
/// warning.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Result of one streaming import run.
///
/// `ended_early` carries the source's failure text when the stream died
/// before its natural end. The rows already stored are KEPT (partial-load
/// semantics), but the run was NOT clean and the caller must say so — a
/// truncated import used to be indistinguishable from a complete one.
#[derive(Debug, Default)]
#[must_use]
pub struct ImportOutcome {
    /// Links STORED over the WHOLE run. Writes go through the write-behind
    /// driver's background task and its end-of-run barrier, so this is the
    /// driver's run-wide committed-row count — NOT the parsed count, and not
    /// just the barrier's own return value. That is the "only what was STORED"
    /// invariant.
    pub links: usize,
    pub summary: ValidationSummary,
    pub ended_early: Option<String>,
}

/// Streaming byte source — the seam every source kind normalizes to.
///
/// An HTTP subscription wraps `Response::chunk()`; a Telegram channel
/// (`crate::ops::telegram::TelegramSource`) yields one preview page per call.
/// Each `next_chunk` returns an arbitrarily sized piece of the logical stream;
/// the decoder accepts any size, and `None` ends the source.
pub trait UrlSource: Send {
    fn next_chunk(&mut self) -> Pin<Box<dyn Future<Output = Option<SourceBatch>> + Send + '_>>;
}

/// HTTP-backed source: one response body, streamed.
pub struct HttpSource {
    response: reqwest::Response,
    /// `scheme://host[:port]/path` of the final response URL, so a body-read
    /// failure names WHICH feed broke (2026-11-24 audit G7). Query/fragment
    /// dropped: a subscription URL can carry a token.
    source: String,
    bytes: usize,
}

impl HttpSource {
    #[must_use]
    pub fn new(response: reqwest::Response) -> Self {
        let source = source_label(response.url());
        Self {
            response,
            source,
            bytes: 0,
        }
    }
}

/// Cap for [`source_label`]: long enough for origin + path, short enough that a
/// pasted multi-kilobyte path cannot flood the log store.
const SOURCE_LABEL_MAX: usize = 96;

/// `scheme://host[:port]/path`, query and fragment dropped, capped.
fn source_label(url: &reqwest::Url) -> String {
    let mut out = url.origin().ascii_serialization();
    out.push_str(url.path());
    if out.chars().count() > SOURCE_LABEL_MAX {
        out = out.chars().take(SOURCE_LABEL_MAX - 1).collect();
        out.push('…');
    }
    out
}

/// One body-read failure's text: source, bytes already served, cause.
fn body_read_error(source: &str, bytes: usize, cause: &impl std::fmt::Display) -> String {
    format!("body read failed for {source} after {bytes} bytes: {cause}")
}

impl UrlSource for HttpSource {
    fn next_chunk(&mut self) -> Pin<Box<dyn Future<Output = Option<SourceBatch>> + Send + '_>> {
        Box::pin(async {
            match self.response.chunk().await {
                Ok(Some(chunk)) => {
                    self.bytes = self.bytes.saturating_add(chunk.len());
                    Some(Ok(chunk))
                }
                Ok(None) => None,
                Err(e) => Some(Err(body_read_error(&self.source, self.bytes, &e))),
            }
        })
    }
}

/// Collect a stream of arbitrary byte chunks into complete share-URLs,
/// drained in batches of `batch_size` URLs. Wraps the existing
/// [`leas_config::subscription::StreamingDecoder`] so base64 and
/// plain-text bodies work unchanged.
struct UrlBatcher {
    decoder: leas_config::subscription::StreamingDecoder,
    queue: std::collections::VecDeque<String>,
    batch_size: usize,
}

impl UrlBatcher {
    const fn new(batch_size: usize) -> Self {
        Self {
            decoder: leas_config::subscription::StreamingDecoder::new(),
            queue: std::collections::VecDeque::new(),
            batch_size,
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<(), String> {
        // Fed straight through: the decoder is chunking-invariant, so there is
        // no reason to stage a copy of the whole body first.
        let urls = self.decoder.feed(chunk)?;
        self.queue.extend(urls);
        Ok(())
    }

    /// Single URLs the decoder dropped for exceeding its line cap.
    const fn overlong_lines(&self) -> usize {
        self.decoder.overlong_lines()
    }

    /// Drain one batch of complete URLs (shorter only at end-of-stream).
    fn take_batch(&mut self) -> Option<Vec<String>> {
        if self.queue.is_empty() {
            return None;
        }
        let take = self.batch_size.min(self.queue.len());
        Some(self.queue.drain(..take).collect())
    }

    /// Flush the decoder's carry-over at end-of-stream.
    fn finalize(&mut self) -> Result<(), String> {
        let urls = self.decoder.finalize()?;
        self.queue.extend(urls);
        Ok(())
    }
}

/// Run a full streaming import: gather URL batches off `source`, parse +
/// persist each batch immediately, deliver progress through `on_progress`.
///
/// Returns the links persisted, the whole-run summary, and — when the source
/// died before its natural end — the failure text.
///
/// Partial-load semantics: a source error mid-stream ends the run with
/// everything already committed; only a failure INSIDE a batch persist is
/// logged-and-skipped per batch (same as the buffered path).
pub async fn run_streaming_import<F>(
    source: &mut dyn UrlSource,
    db: &Arc<Database>,
    group_id: Option<&str>,
    validation: &ValidationSettings,
    batch_size: usize,
    on_progress: Option<&F>,
    budget: leas_config::app_config::ImportConfig,
) -> ImportOutcome
where
    F: Fn(usize) + Send + Sync,
{
    // Bound each source chunk: a hung source (open socket, no data) must
    // degrade to a partial result, never hang the import.
    const CHUNK_TIMEOUT: Duration = Duration::from_secs(120);
    // Aggregate budgets for one feed, now CONFIGURABLE
    // (`specs/2026-10-02-import-budget-design.md`). reqwest transparently
    // decodes gzip, so `chunk.len()` is the DECODED size: a feed host answering
    // with an unbounded body (or an endless stream) must be cut off, and a feed
    // that yields unbounded rows must stop too (finding f12). `0` disables.
    //
    // The defaults are the constants that used to live here, so a config with no
    // `import` section behaves exactly as before.
    let max_feed_bytes = if budget.max_feed_bytes == 0 {
        usize::MAX
    } else {
        usize::try_from(budget.max_feed_bytes).unwrap_or(usize::MAX)
    };
    let max_feed_links = if budget.max_feed_links == 0 {
        usize::MAX
    } else {
        budget.max_feed_links
    };
    let mut feed_bytes = 0usize;
    let mut batcher = UrlBatcher::new(batch_size);
    let mut summary = ValidationSummary::default();
    // Parsed-link total: what the run STAGED, which is what `on_progress`
    // reports (parsed, not yet necessarily stored). Reconciled against the
    // final flush's `stored` below.
    let mut staged_count = 0usize;
    // Mint of the per-batch staging ids. Monotonic and unique: two batches
    // pending at once must be two pending-map entries, or the later one
    // overwrites the earlier and its rows are never written.
    let mut next_seq = 0u64;
    let driver = ImportRun::new(db);
    // Set by every non-natural end of the stream (stall, source error,
    // undecodable bytes): the loop still drains what it has, but the caller
    // learns the run was cut short.
    let mut ended_early: Option<String> = None;
    // URLs that parsed but whose batch could not be persisted after every
    // retry. Distinct from `links`, which counts only what was STORED, and
    // from the budget paths: a dropped batch is silent data loss, so it must
    // surface through `ended_early` like any other short run.
    let mut dropped_total = 0usize;
    // Deterministic-id dedup across the WHOLE run (protocol rows are shared
    // across endpoints; feeds repeat one protocol config over many servers).
    let mut seen_protocols = std::collections::HashSet::new();
    let mut seen_endpoints = std::collections::HashSet::new();
    let mut seen_links = std::collections::HashSet::new();

    loop {
        // Gather until one batch is ready or the stream ends.
        let batch = loop {
            // Drain whatever the queue already satisfies.
            if let Some(batch) = batcher.take_batch() {
                break Some(batch);
            }
            let Ok(next) = tokio::time::timeout(CHUNK_TIMEOUT, source.next_chunk()).await else {
                tracing::warn!(
                    target: "tui::ops::subscriptions",
                    "Source chunk timed out after {CHUNK_TIMEOUT:?} — finishing import with partial results"
                );
                ended_early = Some(format!("source stalled: no chunk within {CHUNK_TIMEOUT:?}"));
                break None;
            };
            match next {
                None => break None, // clean end-of-stream
                Some(Err(e)) => {
                    tracing::warn!(
                        target: "tui::ops::subscriptions",
                        "Source ended early: {e} — keeping already-stored batches"
                    );
                    ended_early = Some(e);
                    break None;
                }
                Some(Ok(chunk)) => {
                    feed_bytes = feed_bytes.saturating_add(chunk.len());
                    if feed_bytes > max_feed_bytes {
                        // Name the knob: the recorded occurrences were both a
                        // few kilobytes over a 64 MiB ceiling, and the log line
                        // was the only place the number existed.
                        let ceiling = if max_feed_bytes % (1024 * 1024) == 0 {
                            format!("{} MiB", max_feed_bytes / (1024 * 1024))
                        } else {
                            format!("{max_feed_bytes} bytes")
                        };
                        tracing::warn!(
                            target: "tui::ops::subscriptions",
                            "Feed exceeded the {ceiling} byte budget ({feed_bytes} bytes) — stopping with partial results; raise `import.max_feed_bytes` (0 = unbounded) to accept this feed"
                        );
                        // The group row clips the reason to its Status column
                        // (`ui/sources.rs`: 20 cells, 40 on a wide pane), so
                        // the knob name has to LEAD — a tail is never shown.
                        ended_early = Some(format!(
                            "{ceiling} byte budget — raise import.max_feed_bytes"
                        ));
                        break None;
                    }
                    if let Err(e) = batcher.feed(&chunk) {
                        tracing::error!(
                            target: "tui::ops::subscriptions",
                            "Source data could not be decoded after {feed_bytes} bytes: {e} — keeping already-stored batches"
                        );
                        ended_early = Some(format!("undecodable source data: {e}"));
                        break None;
                    }
                }
            }
        };

        let Some(batch) = batch else {
            // End of stream (clean or partial): flush the decoder tail, then
            // persist every remaining batch until the queue is drained.
            if let Err(e) = batcher.finalize() {
                // trailing carry-over bytes undecodable — queued URLs still valid
                tracing::debug!(target: "tui::ops::subscriptions", "Finalize had undecodable trailing bytes: {e}");
            }
            while let Some(tail) = batcher.take_batch() {
                let (rows, s) = parse_batch(
                    next_seq,
                    &tail,
                    group_id,
                    validation,
                    &mut seen_protocols,
                    &mut seen_endpoints,
                    &mut seen_links,
                );
                next_seq += 1;
                staged_count += rows.links.len();
                driver.push(rows);
                summary.merge(&s);
                if let Some(cb) = on_progress {
                    cb(staged_count);
                }
            }
            break;
        };

        let (rows, s) = parse_batch(
            next_seq,
            &batch,
            group_id,
            validation,
            &mut seen_protocols,
            &mut seen_endpoints,
            &mut seen_links,
        );
        next_seq += 1;
        staged_count += rows.links.len();
        driver.push(rows);
        summary.merge(&s);
        if let Some(cb) = on_progress {
            cb(staged_count);
        }
        if staged_count > max_feed_links {
            tracing::warn!(
                target: "tui::ops::subscriptions",
                "Feed exceeded the {max_feed_links}-link budget ({staged_count} links) — stopping with partial results"
            );
            ended_early = Some(format!("feed over the {max_feed_links}-link budget"));
            break;
        }
        tokio::task::yield_now().await;
    }

    // End of import: the coordinated flush. Persist-time failures surface HERE
    // (not per batch) and are attributed to the run as a whole — still
    // reported, never swallowed. `stored` is the RUN-WIDE total: the baseline
    // was taken before the parse loop, so background flushes are inside it.
    let flushed = driver.finish().await;
    let staged_left = flushed.staged_left;
    // A driver re-stages a window it could not write, so the shortfall is what
    // the caller loses. `saturating_sub` because a link written by an EARLIER
    // window counts in both totals only once; the reconciliation is exact
    // because every staged link is written by at most one window.
    let flush_dropped = staged_count.saturating_sub(flushed.stored);
    if flush_dropped > 0 || staged_left > 0 {
        tracing::error!(
            target: "tui::ops::subscriptions",
            "{flush_dropped} parsed link(s) were NOT stored ({} batch(es) still staged): \
             every flush attempt failed",
            staged_left,
        );
    }
    dropped_total += flush_dropped;

    if dropped_total > 0 {
        tracing::error!(
            target: "tui::ops::subscriptions",
            "{dropped_total} URL(s) were parsed but NOT stored: every retry of their batch failed",
        );
        let base = format!("{dropped_total} URL(s) dropped after failed persists");
        ended_early = Some(
            ended_early.map_or_else(|| base.clone(), |reason| format!("{reason}; plus {base}")),
        );
    }

    // Single URLs longer than the decoder's line cap are dropped by the
    // decoder itself (never parsed), so they are not in `dropped_total` above.
    // A silent drop is data loss, so name it in `ended_early` too.
    let overlong = batcher.overlong_lines();
    if overlong > 0 {
        tracing::warn!(
            target: "tui::ops::subscriptions",
            "{overlong} single URL(s) exceeded the decoder's line cap and were dropped",
        );
        let base = format!("{overlong} over-long URL(s) dropped");
        ended_early = Some(
            ended_early.map_or_else(|| base.clone(), |reason| format!("{reason}; plus {base}")),
        );
    }

    // The import is the app's burst-shaped workload: the parse buffers, the
    // per-window row families and the write-behind staging are all free by
    // here, but the allocator keeps their pages because an idle session never
    // allocates enough to fire its purge timer. Hand them back now.
    crate::alloc::job_boundary("import");

    ImportOutcome {
        // STORED, not staged: the "only what was STORED" invariant the
        // `links` doc comment names.
        links: flushed.stored,
        summary,
        ended_early,
    }
}

/// Parse one URL batch into the four row families the bulk upserts take, with
/// NO database access (the exact body of one chunk iteration from
/// `persist_parsed_urls`, so both paths share dedup semantics).
///
/// The parse half is deliberately separate from the write: the write goes
/// through [`leas_db::WriteBehind`] (which owns the transaction), so
/// everything here is CPU plus the caller's dedup sets. `batch_links` is the
/// staged batch's own link count — the run's `staged_count`.
fn parse_batch(
    seq: u64,
    batch: &[String],
    group_id: Option<&str>,
    validation: &ValidationSettings,
    seen_protocols: &mut std::collections::HashSet<i64>,
    seen_endpoints: &mut std::collections::HashSet<i64>,
    seen_links: &mut std::collections::HashSet<(i64, i64)>,
) -> (leas_db::SourceBatch, ValidationSummary) {
    let (profiles, batch_summary) = leas_config::subscription::parse_url_batch(batch, validation);

    let mut endpoints: Vec<leas_db::models::Endpoint> = Vec::new();
    let mut protocols: Vec<leas_db::models::Protocol> = Vec::new();
    let mut links: Vec<leas_db::models::ProfileStats> = Vec::new();
    let mut group_links: Vec<leas_db::models::EndpointGroup> = Vec::new();
    let mut ip_literals: Vec<(leas_db::models::EndpointId, std::net::IpAddr)> = Vec::new();

    for profile in profiles {
        let parsed = profile.parsed;
        if parsed.endpoints.is_empty() {
            continue;
        }
        let protocol = crate::state::protocol_from_essentials(parsed.protocol);
        let protocol_id = protocol.id;
        if seen_protocols.insert(protocol_id.get()) {
            protocols.push(protocol);
        }
        for ep in parsed.endpoints {
            let literal_ip = ep.host.parse::<std::net::IpAddr>().ok();
            let endpoint = crate::state::endpoint_from_essentials_owned(ep);
            let endpoint_id = endpoint.id;
            if seen_links.insert((protocol_id.get(), endpoint_id.get())) {
                if seen_endpoints.insert(endpoint_id.get()) {
                    // An IP-literal host's address lives in `endpoint_ip`
                    // (db-rewamp D10) — the import writes it with the row.
                    if let Some(ip) = literal_ip {
                        ip_literals.push((endpoint_id, ip));
                    }
                    endpoints.push(endpoint);
                }
                let link = crate::state::link_from_parsed_with_id(protocol_id, endpoint_id);
                let last_seen_at = link.last_seen_at;
                links.push(link);
                if let Some(gid) = group_id {
                    group_links.push(leas_db::models::EndpointGroup {
                        endpoint_id,
                        group_id: gid.to_owned(),
                        last_seen_at,
                        sort_order: None,
                        endpoint: toasty::Deferred::default(),
                        group: toasty::Deferred::default(),
                    });
                }
            }
        }
    }

    (
        leas_db::SourceBatch {
            seq,
            endpoints,
            protocols,
            links,
            group_links,
            ip_literals,
        },
        batch_summary,
    )
}

/// Batches per driver window on the import path.
///
/// The driver's `flush_rows` counts staged BATCHES (each carries up to
/// `PERSIST_CHUNK` links), so this is the transaction width in link terms:
/// eight 500-URL batches ≈ 4,000 links, close to what the old per-batch
/// transactions moved and far below the point where one transaction's WAL
/// growth stalls the UI.
pub const IMPORT_FLUSH_BATCHES: usize = 8;

/// Flush interval of the import driver's timer path.
const IMPORT_FLUSH_INTERVAL: Duration = Duration::from_millis(200);

/// Attempts for the import's end-of-run flush. Copied from the ping batch's
/// `FINAL_FLUSH_ATTEMPTS`: contention with a concurrent writer is transient
/// and the driver already waits `busy_timeout` inside each attempt, so this is
/// a short bounded retry, not a stacked backoff.
const FINAL_FLUSH_ATTEMPTS: u32 = 3;

/// Build the import's write-behind driver over `db`.
#[must_use]
pub fn import_driver(db: &Arc<Database>) -> Arc<leas_db::WriteBehind<leas_db::SourceSpec>> {
    leas_db::WriteBehind::new(Arc::clone(db), IMPORT_FLUSH_BATCHES, IMPORT_FLUSH_INTERVAL)
}

/// One import run's driver, its background flush task, and the counter snapshot
/// its stored count is measured from.
///
/// # Why the task is spawned (F2, final review 2026-10-05)
///
/// The design spec's durability contract (§3.3) promises an import loses at
/// most `max_staged_age` — 15 s at this driver's 200 ms tick × 75 ticks — on a
/// crash. That promise needs a flush task: `spawn_flush_task` is what drains
/// the staging map during the run. Nothing spawned one, so every staged
/// [`leas_db::SourceBatch`] stayed pending for the WHOLE run — a crash lost
/// the entire feed, not 15 s of it, and the pending map grew with the feed.
///
/// The task makes the stored count harder to state, not impossible: `flush`
/// returns `Err` for a flush that committed some windows and then failed, and
/// a retry writes only the re-staged remainder, so neither the `Err` nor the
/// retry's `Ok` accounts for the windows in between. Snapshotting
/// `committed_total` at RUN START and taking the delta at the end does account
/// for them: the counter only ever advances when a transaction COMMITS, and
/// every background flush's commits land inside the delta. So one baseline,
/// taken before the first [`Self::push`], covers the background commits, and
/// the end-of-run delta counts each of them exactly once.
pub(crate) struct ImportRun {
    driver: Arc<leas_db::WriteBehind<leas_db::SourceSpec>>,
    committed_at_start: u64,
    flush_task: tokio::task::JoinHandle<()>,
}

impl ImportRun {
    /// Start a run: snapshot the baseline, then spawn the flush task.
    ///
    /// The snapshot is taken BEFORE the task exists, so no background commit
    /// can slip in under it.
    pub(crate) fn new(db: &Arc<Database>) -> Self {
        let driver = import_driver(db);
        let committed_at_start = driver.committed_total();
        let flush_task = driver.spawn_flush_task();
        Self {
            driver,
            committed_at_start,
            flush_task,
        }
    }

    /// Stage one parsed batch. Never awaits; see
    /// [`leas_db::WriteBehind::push`].
    pub(crate) fn push(&self, batch: leas_db::SourceBatch) {
        self.driver.push(batch);
    }

    /// The driver, for tests that must observe it across the run's drop.
    #[cfg(test)]
    fn driver(&self) -> Arc<leas_db::WriteBehind<leas_db::SourceSpec>> {
        Arc::clone(&self.driver)
    }

    /// The run's final barrier, then the run-wide stored count.
    ///
    /// Ordering is load-bearing. The barrier runs FIRST and the task is aborted
    /// only once it has returned — the abort comes from `Drop` below, which fires
    /// when `self` goes out of scope at the end of this function. The barrier
    /// takes the driver's gate, so it waits out any background flush already in
    /// flight and then drains everything the run staged; by the time `Drop`
    /// aborts, a successful barrier has left nothing staged, and a background
    /// flush woken in that window drains an empty map and returns `Ok(0)`.
    /// Aborting first would be the unsafe order: a task aborted mid-transaction
    /// loses the rows its drain already removed from the pending map, with no
    /// re-stage to put them back.
    pub(crate) async fn finish(self) -> FinalFlush {
        let mut flushed = flush_import(&self.driver, self.committed_at_start).await;
        // Read the leftovers while `self` — and its flush task — is still alive.
        flushed.staged_left = self.driver.staged_len();
        flushed
    }
}

impl Drop for ImportRun {
    /// Abort the flush task when a run is dropped WITHOUT finishing.
    ///
    /// `finish` is the happy path, but an import can end without reaching it:
    /// `do_update_subscription`'s 30-minute timeout, a cancelled task, a panic
    /// anywhere in the parse loop. Dropping a `JoinHandle` only DETACHES it —
    /// the task keeps running, and [`leas_db::WriteBehind::run`] is an
    /// infinite loop. So a dropped run would leave behind, for the life of the
    /// process, a task holding the driver `Arc` and its staged rows and waking
    /// every 200 ms to drain a map nobody will push to again — one per aborted
    /// import.
    ///
    /// Aborting here loses whatever was still staged, which is the right
    /// outcome: an abandoned import has no barrier to write it, and holding it
    /// in memory forever is strictly worse. It is the same trade the tail of
    /// `finish` already makes when a barrier fails, and it introduces no new
    /// class of loss — rows no flush ever wrote were never reported as stored.
    ///
    /// `finish` relies on this too: it runs the barrier first and lets `self`'s
    /// drop perform the abort, so the ordering that matters is stated once.
    fn drop(&mut self) {
        self.flush_task.abort();
    }
}

/// The result of the end-of-import coordinated flush: links actually STORED,
/// and staged entries still pending afterwards (non-zero only when every
/// attempt failed).
#[derive(Debug, Clone, Copy)]
pub(crate) struct FinalFlush {
    pub(crate) stored: usize,
    pub(crate) staged_left: usize,
}

/// Write everything the run staged, with a bounded retry, and report what
/// landed over the WHOLE run.
///
/// `committed_at_start` is [`ImportRun`]'s pre-spawn baseline, so the delta
/// spans the background flushes the task performed during the run AND this
/// barrier's own windows. Two things make it exact rather than approximate:
///
/// * `flush` returns `Err` for a flush that committed some windows and then
///   failed, and the next attempt writes only the re-staged remainder — so
///   neither the `Err` nor the retry's `Ok` accounts for the windows in
///   between. The counter does.
/// * The counter only advances when a transaction COMMITS, so a window a retry
///   re-writes is counted once, at the attempt that landed it.
///
/// Whatever did not reach the database is the caller's `dropped_total` (see
/// [`run_streaming_import`]), which reconciles against `staged_count`.
async fn flush_import(
    driver: &leas_db::WriteBehind<leas_db::SourceSpec>,
    committed_at_start: u64,
) -> FinalFlush {
    let mut last_error = None;
    for attempt in 0..FINAL_FLUSH_ATTEMPTS {
        match driver.flush().await {
            Ok(_) => {
                last_error = None;
                break;
            }
            Err(error) => {
                // A failed flush re-stages the unwritten remainder, so the
                // next attempt writes all of it.
                tracing::warn!(
                    target: "tui::ops::subscriptions",
                    "import flush attempt {} failed: {error}",
                    attempt + 1,
                );
                last_error = Some(error);
                tokio::time::sleep(Duration::from_millis(50u64 << attempt.min(3))).await;
            }
        }
    }
    if let Some(error) = last_error {
        tracing::error!(
            target: "tui::ops::subscriptions",
            "import flush failed after {FINAL_FLUSH_ATTEMPTS} attempts: {error}",
        );
    }
    let stored = usize::try_from(driver.committed_total().saturating_sub(committed_at_start))
        .unwrap_or(usize::MAX);
    FinalFlush {
        stored,
        staged_left: driver.staged_len(),
    }
}

/// The HTTP client every source fetch uses: user agent, both deadlines, the
/// safe redirect policy and, when one exists, the live tunnel.
///
/// `proxy` is the live tunnel's `SOCKS5h` endpoint. When present, DNS is
/// delegated to the running core so domain routing rules match the source
/// hostname.
///
/// # Errors
///
/// The failure text when the proxy or the client cannot be built; logging is
/// the caller's (it travels in `ended_early`, one line per event).
pub(crate) fn http_client(
    user_agent: &str,
    proxy: Option<&ProxyEndpoint>,
) -> Result<reqwest::Client, String> {
    // Two budgets, never one total deadline: the total deadline used to cover
    // the whole body AND the consumer's persist work between reads, so a
    // large feed was killed mid-stream and looked like a clean run.
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .redirect(leas_core::http::safe_redirect_policy(false));
    if let Some(proxy) = proxy {
        let proxy_url = proxy.socks5h_url();
        let configured = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| format!("SOCKS5 proxy setup failed for {proxy_url}: {e}"))?;
        builder = builder.proxy(configured);
    }
    builder.build().map_err(|e| {
        // No `tracing::error!`: the caller's INCOMPLETE line owns this text
        // (`ended_early` carries it) — one event, one line (audit G8).
        format!("HTTP client build failed: {e}")
    })
}

/// HTTP convenience: fetch a subscription URL and stream it through
/// [`run_streaming_import`]. Equivalent to the old buffered path but never
/// holds the whole body in memory.
pub async fn import_http_subscription(
    url: &str,
    user_agent: &str,
    db: &Arc<Database>,
    group_id: Option<&str>,
    validation: &ValidationSettings,
    budget: leas_config::app_config::ImportConfig,
    proxy: Option<&ProxyEndpoint>,
) -> ImportOutcome {
    let client = match http_client(user_agent, proxy) {
        Ok(client) => client,
        Err(reason) => {
            return ImportOutcome {
                ended_early: Some(reason),
                ..ImportOutcome::default()
            };
        }
    };
    let response = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            // reqwest's Display is "error sending request for url (…)" — the
            // stage (DNS, TLS, timeout, disk) is only in the source chain, and
            // the 2026-11-19/20 run left 24 such lines with no cause.
            // No `tracing::error!` here: the import pipeline's INCOMPLETE
            // line and the `Subscription update failed` event are the single
            // owners of this text (`ended_early` carries it), so one network
            // failure used to be logged twice (2026-11-24 audit G8).
            let why = describe_error(&e);
            return ImportOutcome {
                ended_early: Some(format!("HTTP fetch failed: {why}")),
                ..ImportOutcome::default()
            };
        }
    };
    run_streaming_import(
        &mut HttpSource::new(response),
        db,
        group_id,
        validation,
        PERSIST_CHUNK,
        None::<&fn(usize)>,
        budget,
    )
    .await
}

/// `Display` plus the source chain, bounded to three causes.
///
/// `reqwest::Error`'s own `Display` is `error sending request for url (…)`;
/// the actionable stage (resolve, connect, TLS, timeout) is its source. The
/// persisted log keeps this text, so a fetch failure names the stage instead of
/// only the URL (2026-11-19/20: 24 such lines, no cause).
fn describe_error(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    let mut depth = 0;
    while let Some(cause) = source {
        if depth == 3 {
            break;
        }
        out.push_str(" — caused by: ");
        out.push_str(&cause.to_string());
        source = cause.source();
        depth += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use leas_config::import_export::ValidationSettings;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn source_label_keeps_origin_and_path_without_query() {
        let url =
            reqwest::Url::parse("https://feed.example:8443/sub/token?key=secret#frag").unwrap();
        assert_eq!(source_label(&url), "https://feed.example:8443/sub/token");
        let long = format!("https://h.example/{}", "a".repeat(200));
        let label = source_label(&reqwest::Url::parse(&long).unwrap());
        assert!(label.chars().count() <= SOURCE_LABEL_MAX, "{label}");
        assert!(label.ends_with('…'), "{label}");
    }

    #[tokio::test]
    async fn a_truncated_body_names_the_source_and_served_bytes() {
        leas_core::ensure_tls_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("feed bind");
        let port = listener.local_addr().expect("feed addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("feed accept");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await.expect("request");
                head.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n")
                .await
                .expect("head");
            stream.write_all(&[b'a'; 100]).await.expect("partial body");
            stream.shutdown().await.expect("truncate");
        });

        let db = Arc::new(Database::in_memory().await.expect("db"));
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            import_http_subscription(
                &format!("http://127.0.0.1:{port}/feed"),
                "leas-test",
                &db,
                None,
                &ValidationSettings::default(),
                leas_config::app_config::ImportConfig::default(),
                None,
            ),
        )
        .await
        .expect("import timed out");
        server.await.expect("feed task");

        let reason = outcome
            .ended_early
            .expect("a truncated body must end early");
        assert!(
            reason.contains(&format!("for http://127.0.0.1:{port}/feed")),
            "{reason}"
        );
        assert!(reason.contains("after 100 bytes"), "{reason}");
    }

    fn valid_vmess_url(host: &str) -> String {
        let qr = serde_json::json!({
            "v": "2", "ps": "test", "add": host, "port": "443",
            "id": "550e8400-e29b-41d4-a716-446655440000", "aid": "0", "scy": "auto",
            "net": "tcp", "type": "none", "host": "", "path": "", "tls": "",
            "sni": "", "alpn": "", "fp": "", "insecure": "0",
        });
        let b64 = base64_simd::STANDARD.encode_to_string(serde_json::to_string(&qr).unwrap());
        format!("vmess://{b64}")
    }

    #[tokio::test]
    async fn subscription_http_via_socks5h() {
        leas_core::ensure_tls_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy = ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: listener.local_addr().expect("proxy addr").port(),
        };
        let body = valid_vmess_url("1.2.3.4");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("proxy accept");
            let mut greeting = [0u8; 2];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0u8; usize::from(greeting[1])];
            stream.read_exact(&mut methods).await.expect("methods");
            stream.write_all(&[5, 0]).await.expect("auth reply");

            let mut request = [0u8; 4];
            stream.read_exact(&mut request).await.expect("request head");
            assert_eq!(request, [5, 1, 0, 3], "CONNECT by domain name");
            let mut domain_len = [0u8; 1];
            stream
                .read_exact(&mut domain_len)
                .await
                .expect("domain length");
            let mut domain = vec![0u8; usize::from(domain_len[0])];
            stream.read_exact(&mut domain).await.expect("domain");
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await.expect("port");
            assert_eq!(String::from_utf8(domain).unwrap(), "subscription.invalid");
            assert_eq!(u16::from_be_bytes(port), 80);
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .expect("connect reply");

            let mut http = Vec::new();
            while !http.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await.expect("http request");
                http.push(byte[0]);
                assert!(http.len() < 8192, "HTTP request head too large");
            }
            let http = String::from_utf8_lossy(&http);
            assert!(http.starts_with("GET /feed HTTP/1.1"), "{http}");
            assert!(
                http.to_ascii_lowercase()
                    .contains("host: subscription.invalid"),
                "{http}"
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("http response");
            stream.shutdown().await.expect("proxy shutdown");
        });

        let db = Arc::new(Database::in_memory().await.expect("db"));
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            import_http_subscription(
                "http://subscription.invalid/feed",
                "leas-test",
                &db,
                None,
                &ValidationSettings::default(),
                leas_config::app_config::ImportConfig::default(),
                Some(&proxy),
            ),
        )
        .await
        .expect("import timed out");
        assert_eq!(outcome.links, 1);
        assert!(outcome.ended_early.is_none(), "{:?}", outcome.ended_early);
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("proxy task timed out")
            .expect("proxy task panicked");
    }

    /// Source that replays pre-split byte chunks, then optionally fails.
    struct ScriptedSource<I> {
        chunks: I,
    }

    impl<I> UrlSource for ScriptedSource<I>
    where
        I: Iterator<Item = SourceBatch> + Send,
    {
        fn next_chunk(&mut self) -> Pin<Box<dyn Future<Output = Option<SourceBatch>> + Send + '_>> {
            Box::pin(async { self.chunks.next() })
        }
    }

    /// A page request filtered to one group (the retired
    /// `get_active_endpoints_by_group` coverage, now on the query).
    fn group_page_request(group: &str) -> leas_db::profiles_query::PageRequest {
        leas_db::profiles_query::PageRequest {
            state: leas_linkstate::StateMask::ALL,
            domain: leas_db::models::LinkDomain::All,
            active_threshold: 0,
            search: None,
            group_id: Some(group.to_string()),
            sort: leas_db::profiles_query::PageSort::Test,
            ascending: true,
            offset: 0,
            limit: 10_000,
        }
    }

    #[tokio::test]
    async fn streaming_import_splits_and_persists_in_batches() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        // 4 hosts, 3-byte chunks to force multi-chunk URLs through the batcher.
        let body = ["1.2.3.4", "5.6.7.8", "9.10.11.12", "13.14.15.16"]
            .iter()
            .map(|h| valid_vmess_url(h))
            .collect::<Vec<_>>()
            .join("\n");
        let mut source = ScriptedSource {
            chunks: body
                .as_bytes()
                .chunks(3)
                .map(|c| Ok(bytes::Bytes::copy_from_slice(c))),
        };

        let outcome = run_streaming_import(
            &mut source,
            &db,
            Some("g1"),
            &validation,
            2,
            None::<&fn(usize)>,
            leas_config::app_config::ImportConfig::default(),
        )
        .await;
        assert_eq!(outcome.links, 4, "one link per unique host");
        assert_eq!(outcome.summary.total_errors, 0);
        assert_eq!(outcome.ended_early, None, "clean end-of-stream");
        let meta = db
            .profiles_page(&group_page_request("g1"))
            .await
            .expect("rows");
        assert_eq!(meta.ids.len(), 4);

        // db-rewamp D10 invariant: an IP-literal endpoint's address lives in
        // `endpoint_ip` (its only home once `endpoints.host` is gone), and
        // exactly one row — the literal itself. Without this the import would
        // write an endpoint whose dial target / rank `addr` / page Address
        // column are all empty, unnoticed (fixtures seed `resolved_ips` by
        // hand, so only a real import exercises the writer).
        let ids: Vec<_> = meta.ids.clone();
        let resolutions = db.endpoint_resolutions(&ids).await.expect("addresses");
        let expected: std::collections::HashSet<std::net::IpAddr> =
            ["1.2.3.4", "5.6.7.8", "9.10.11.12", "13.14.15.16"]
                .iter()
                .map(|h| h.parse().unwrap())
                .collect();
        let stored: std::collections::HashSet<std::net::IpAddr> = resolutions
            .values()
            .flat_map(|addrs| addrs.iter().map(|(ip, _)| *ip))
            .collect();
        assert_eq!(
            stored, expected,
            "every imported IP literal must have exactly one endpoint_ip row",
        );
        for addrs in resolutions.values() {
            assert_eq!(addrs.len(), 1, "one address per literal");
        }
    }

    /// A feed that streams past the decode budget must stop early instead of
    /// buffering/parsing an unbounded body (finding f12).
    #[tokio::test]
    async fn streaming_import_stops_at_the_byte_budget() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        // A configured ceiling, not the default one: the default is a policy
        // number that moves (256 MiB since the 2026-11-16 large-feed fix), and
        // pinning it here would need a 256 MiB allocation to exercise the same
        // path. Content is irrelevant — the budget is checked before the bytes
        // are decoded, so nothing is buffered and `links` stays 0.
        let chunk = bytes::Bytes::from(vec![b'x'; 4096]);
        let mut source = ScriptedSource {
            chunks: std::iter::once(Ok(chunk)),
        };
        let outcome = run_streaming_import(
            &mut source,
            &db,
            None,
            &validation,
            2,
            None::<&fn(usize)>,
            leas_config::app_config::ImportConfig {
                max_feed_bytes: 1024,
                max_feed_links: 0,
            },
        )
        .await;
        let reason = outcome.ended_early.expect("budget must end the run early");
        assert!(
            reason.contains("byte budget"),
            "reason must name the budget: {reason}"
        );
        assert_eq!(outcome.links, 0);
    }

    /// A CONFIGURED byte budget must cut the feed off, and the reason must name
    /// it — the path the 2026-10-01 run took with the hard-coded constant.
    #[tokio::test]
    async fn a_configured_byte_budget_ends_the_run_and_names_itself() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        let mut source = ScriptedSource {
            chunks: std::iter::once(Ok(bytes::Bytes::from(vec![b'x'; 4096]))),
        };
        let budget = leas_config::app_config::ImportConfig {
            max_feed_bytes: 1024,
            max_feed_links: 0,
        };
        let outcome = run_streaming_import(
            &mut source,
            &db,
            None,
            &validation,
            2,
            None::<&fn(usize)>,
            budget,
        )
        .await;
        let reason = outcome
            .ended_early
            .expect("a configured budget must end the run");
        assert!(
            reason.contains("byte budget"),
            "the reason must name the budget that fired: {reason}",
        );
    }

    /// `0` disables a budget. A feed larger than any non-zero ceiling must still
    /// import whole when the ceiling is 0 — otherwise "unbounded" is a lie and
    /// the knob is a trap.
    #[tokio::test]
    async fn a_zero_budget_is_unbounded() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        let url =
            "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls&type=tcp#n1";
        let mut source = ScriptedSource {
            chunks: std::iter::once(Ok(bytes::Bytes::from(url.as_bytes().to_vec()))),
        };
        let budget = leas_config::app_config::ImportConfig {
            max_feed_bytes: 0,
            max_feed_links: 0,
        };
        let outcome = run_streaming_import(
            &mut source,
            &db,
            None,
            &validation,
            2,
            None::<&fn(usize)>,
            budget,
        )
        .await;
        assert_eq!(
            outcome.ended_early, None,
            "a zero budget must not truncate anything",
        );
        assert_eq!(outcome.links, 1, "the link must still import");
    }

    #[tokio::test]
    async fn streaming_import_reports_early_end_and_keeps_stored_links() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        // Batch size 2 with 4 URL-sized chunks: first TWO URLs persist, then
        // the source errors. Partial-load semantics keep the stored batch —
        // and the run must REPORT the truncation instead of looking clean.
        let mut source = ScriptedSource {
            chunks: vec![
                Ok(bytes::Bytes::from(valid_vmess_url("21.22.23.24"))),
                Ok(bytes::Bytes::from(valid_vmess_url("25.26.27.28"))),
                Err("connection reset".to_string()),
                Ok(bytes::Bytes::from(valid_vmess_url("29.30.31.32"))),
            ]
            .into_iter(),
        };

        let outcome = run_streaming_import(
            &mut source,
            &db,
            Some("g1"),
            &validation,
            2,
            None::<&fn(usize)>,
            leas_config::app_config::ImportConfig::default(),
        )
        .await;
        assert_eq!(
            outcome.links, 2,
            "exactly the two URLs before the failure persist"
        );
        assert_eq!(
            outcome.ended_early.as_deref(),
            Some("connection reset"),
            "the source's own error text reaches the caller"
        );
        let meta = db
            .profiles_page(&group_page_request("g1"))
            .await
            .expect("rows");
        assert_eq!(meta.ids.len(), 2, "no rows after the failure point");
    }

    /// A dropped batch must reach `ended_early`, so the group row comes back
    /// `Error` and the "succeeded" line is suppressed.
    ///
    /// This is the regression T5 exists for: `persist_batch` returned
    /// `(0, summary)` on final failure, so `links` under-counted, `ended_early`
    /// stayed `None`, and the user was told "N profiles" for a feed that had
    /// silently lost whole 500-URL batches. A budget-exit test does NOT pin this
    /// — it would still pass with the wiring removed — so the failure is injected
    /// the way the link writer's own contention tests do it: a second connection
    /// holds the write lock, so every persist attempt and every retry fails.
    #[tokio::test]
    async fn a_dropped_batch_is_reported_not_swallowed() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();

        // Seed one real link so the batch has something to write.
        let url =
            "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls&type=tcp#n1";
        let parsed = leas_config::import_export::parse_share_url(url, &validation).expect("parse");
        for profile in &parsed.parsed.endpoints {
            let ep = crate::state::endpoint_from_essentials(profile);
            db.upsert_endpoint(&ep).await.expect("endpoint");
        }

        // Hold the write lock on a SEPARATE connection: every write the import
        // attempts now fails, and `retry_on_busy` exhausts all five attempts.
        let mut blocker = db.connection().await.expect("blocker connection");
        let mut lock = blocker.transaction().await.expect("lock transaction");
        toasty::sql::statement("UPDATE profile_stats SET version = version + 0")
            .exec(&mut lock)
            .await
            .expect("take the write lock");

        let mut source = ScriptedSource {
            chunks: std::iter::once(Ok(bytes::Bytes::from(url.as_bytes().to_vec()))),
        };
        let outcome = run_streaming_import(
            &mut source,
            &db,
            None,
            &validation,
            1,
            None::<&fn(usize)>,
            leas_config::app_config::ImportConfig::default(),
        )
        .await;

        lock.rollback().await.expect("release the lock");
        drop(blocker);

        assert_eq!(
            outcome.links, 0,
            "nothing could be stored while the lock was held",
        );
        let reason = outcome
            .ended_early
            .clone()
            .expect("a dropped batch must be reported, not swallowed");
        assert!(
            reason.contains("dropped after failed persists"),
            "the reason must name the dropped batch: {reason}",
        );
        let message = crate::ops::subscriptions::partial_import_message_for_test(&outcome);
        assert!(
            message.contains("dropped"),
            "the user-facing message must say rows were lost: {message}",
        );
    }

    #[tokio::test]
    async fn a_short_run_names_its_reason() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        // A configured ceiling over a small chunk: a guaranteed-early exit whose
        // reason must survive into the outcome and the user-facing message.
        let chunk = bytes::Bytes::from(vec![b'x'; 4096]);
        let mut source = ScriptedSource {
            chunks: std::iter::once(Ok(chunk)),
        };
        let outcome = run_streaming_import(
            &mut source,
            &db,
            None,
            &validation,
            2,
            None::<&fn(usize)>,
            leas_config::app_config::ImportConfig {
                max_feed_bytes: 1024,
                max_feed_links: 0,
            },
        )
        .await;

        let reason = outcome
            .ended_early
            .clone()
            .expect("an early exit must carry a reason");
        // The message is the ONE owner both the group row and the log line read.
        let message = crate::ops::subscriptions::partial_import_message_for_test(&outcome);
        assert!(
            message.contains(&reason),
            "the user-facing message must carry the reason: {message}"
        );
        assert!(
            message.contains("stored"),
            "the message must say what survived, not imply a full feed: {message}"
        );
    }

    /// A single URL longer than the decoder's line cap is dropped by the
    /// decoder, so it never reaches the parse loop and is invisible to
    /// `dropped_total`. The run must still REPORT it rather than look clean.
    #[tokio::test]
    async fn an_over_long_url_is_reported_not_silently_dropped() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        // One URL over the 256 KiB line cap, between two that must survive.
        let big = format!("vless://u@x.example:443?p={}#big", "a".repeat(300_000));
        let body = format!("trojan://pw@a.example:443#a\n{big}\ntrojan://pw@c.example:443#c\n");
        let mut source = ScriptedSource {
            chunks: std::iter::once(Ok(bytes::Bytes::from(body))),
        };
        let outcome = run_streaming_import(
            &mut source,
            &db,
            None,
            &validation,
            2,
            None::<&fn(usize)>,
            leas_config::app_config::ImportConfig::default(),
        )
        .await;

        let reason = outcome
            .ended_early
            .expect("a dropped over-long URL must be reported");
        assert!(
            reason.contains("over-long"),
            "the reason must name the drop: {reason}",
        );
        assert_eq!(outcome.links, 2, "the neighbouring URLs still import");
    }

    /// F2 (final review 2026-10-05): the import stages onto a LIVE flush task,
    /// so the run's staged rows reach the database while the run is still
    /// going — and the run-wide `stored` count still reports them exactly once.
    ///
    /// Two properties, both of which the old shape failed. Nothing spawned the
    /// task, so every batch stayed pending until the end-of-import barrier: a
    /// crash lost the whole feed against the spec's 15 s promise, and the
    /// pending map grew with the feed. And once a task DOES flush mid-run, the
    /// barrier's own `Ok(n)` no longer accounts for those windows — only the
    /// baseline delta does.
    #[tokio::test]
    async fn the_import_flushes_during_the_run_and_counts_stored_exactly_once() {
        const BATCHES: usize = super::IMPORT_FLUSH_BATCHES;
        const PER_BATCH: usize = 2;

        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();
        let run = ImportRun::new(&db);

        let mut seen_protocols = std::collections::HashSet::new();
        let mut seen_endpoints = std::collections::HashSet::new();
        let mut seen_links = std::collections::HashSet::new();
        let mut staged_links = 0usize;
        for seq in 0..BATCHES {
            let urls: Vec<String> = (0..PER_BATCH)
                .map(|i| valid_vmess_url(&format!("10.0.{seq}.{i}")))
                .collect();
            let (batch, _) = parse_batch(
                seq as u64,
                &urls,
                Some("g1"),
                &validation,
                &mut seen_protocols,
                &mut seen_endpoints,
                &mut seen_links,
            );
            staged_links += batch.links.len();
            run.push(batch);
        }

        // The staged rows are PHYSICALLY stored before `finish` runs. Without
        // a flush task the barrier below is the only writer, so this poll times
        // out — which is the loss window the finding is about.
        let physical = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let meta = db
                    .profiles_page(&group_page_request("g1"))
                    .await
                    .expect("rows");
                if meta.ids.len() >= staged_links {
                    break meta.ids.len();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the background flush task must store rows DURING the run");
        assert_eq!(
            physical, staged_links,
            "every staged link is on disk before the barrier runs"
        );

        let flushed = run.finish().await;
        assert_eq!(
            flushed.stored, staged_links,
            "the run-wide count includes the background flushes, each link once"
        );
        assert_eq!(flushed.staged_left, 0, "the barrier drained the map");
        let meta = db
            .profiles_page(&group_page_request("g1"))
            .await
            .expect("rows");
        assert_eq!(
            meta.ids.len(),
            staged_links,
            "the reported count and the physical rows agree"
        );
    }

    /// R1 (fix-wave re-review): an import that never reaches `finish` — a
    /// `do_update_subscription` timeout, a cancelled task, a panic in the parse
    /// loop — used to leave its flush task running for the life of the process.
    /// Dropping a `JoinHandle` only detaches it, and
    /// [`leas_db::WriteBehind::run`] is an infinite loop, so the task kept
    /// the driver `Arc`, the staged rows, and a 200 ms wake alive with nothing
    /// left to push.
    ///
    /// `ImportRun::drop` aborts it. The probe is the driver's transaction count:
    /// it is monotonic and only a live flush task advances it, so a count that
    /// stops moving is proof the task is gone.
    #[tokio::test]
    async fn dropping_a_run_stops_its_flush_task() {
        let db = Arc::new(Database::in_memory().await.expect("db"));
        let validation = ValidationSettings::default();

        let (driver, seqs, mut parse_sets) = {
            let run = ImportRun::new(&db);
            let driver = run.driver();
            let mut parse_sets = (
                std::collections::HashSet::new(),
                std::collections::HashSet::new(),
                std::collections::HashSet::new(),
            );
            // Stage enough to cross `flush_rows` so the size trigger fires and
            // the task commits — proof it is live before the drop.
            for seq in 0..super::IMPORT_FLUSH_BATCHES {
                run.push(staged_batch(seq, &mut parse_sets, &validation));
            }
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    if driver.flush_count() > 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the flush task must commit before the run is dropped");
            (driver, super::IMPORT_FLUSH_BATCHES, parse_sets)
        }; // `run` drops here — this is the path under test.
        // Stage a FRESH window through the driver handle we kept. The drain
        // empties the map on every flush, so leftover rows from before the drop
        // are not evidence: a live task would simply find nothing to do. Fresh
        // rows cross `flush_rows` again, so a surviving task is guaranteed to
        // commit — and one that was aborted never will.
        for seq in seqs..seqs + super::IMPORT_FLUSH_BATCHES {
            driver.push(staged_batch(seq, &mut parse_sets, &validation));
        }
        let at_drop = driver.flush_count();

        // Several 200 ms ticks: ample for a live task to notice the new window
        // and commit it.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            driver.flush_count(),
            at_drop,
            "a transaction committed after the drop: the flush task outlived \
             the run",
        );
    }

    /// One parsed batch on fresh hosts, so `seq` never collides with an
    /// earlier batch's dedup keys.
    fn staged_batch(
        seq: usize,
        seen: &mut (
            std::collections::HashSet<i64>,
            std::collections::HashSet<i64>,
            std::collections::HashSet<(i64, i64)>,
        ),
        validation: &ValidationSettings,
    ) -> leas_db::SourceBatch {
        let urls: Vec<String> = (0..2)
            .map(|i| valid_vmess_url(&format!("10.{}.{seq}.{i}", seq / 250)))
            .collect();
        parse_batch(
            seq as u64,
            &urls,
            Some("g1"),
            validation,
            &mut seen.0,
            &mut seen.1,
            &mut seen.2,
        )
        .0
    }

    /// Perf lab (not a gate): a feed over the OLD 64 MiB ceiling must import
    /// whole once the byte ceiling is lifted, and peak RSS must track ROWS, not
    /// feed bytes — the run holds one chunk plus the batcher queue, never the
    /// feed, so a byte ceiling cannot be a memory guard.
    ///
    /// `LEAS_LAB_FEED_MB` (default 80) sets the decoded feed size;
    /// `LEAS_LAB_LINK_PAD` pads each link so a large byte count can carry few
    /// rows. Measured on this machine:
    ///
    /// | decoded | links | wall | peak RSS |
    /// | --- | --- | --- | --- |
    /// | 8 MiB | 27,855 | 2.3 s | 111 MiB |
    /// | 80 MiB, 3 KB links | 25,440 | 1.6 s | 99 MiB |
    /// | 80 MiB, dense | 277,444 | 140.7 s | 187 MiB |
    #[cfg(feature = "perf-lab")]
    #[tokio::test]
    #[ignore = "perf lab: over-64-MiB feed import; run with --features perf-lab -- --ignored"]
    async fn perf_lab_a_feed_over_the_default_ceiling_imports_whole() {
        fn peak_mb() -> f64 {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("VmHWM:"))
                        .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
                })
                .map_or(f64::NAN, |kb| kb as f64 / 1024.0)
        }

        const CHUNK: usize = 1 << 20;
        // Same byte count with 10x fewer links isolates row cost from byte
        // cost: peak RSS must follow ROWS, because a run holds one chunk plus
        // the per-row dedup sets, never the feed.
        let pad: usize = std::env::var("LEAS_LAB_LINK_PAD")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mb: usize = std::env::var("LEAS_LAB_FEED_MB")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(80);
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(Database::open(dir.path().join("lab.db")).await.expect("db"));
        let validation = ValidationSettings::default();

        // Unique host per line: the run dedups links, so a repeated URL would
        // stage one row and measure nothing.
        let mut n: u32 = 0;
        let chunks = std::iter::from_fn(move || {
            let mut body = String::with_capacity(CHUNK + 256);
            while body.len() < CHUNK {
                n = n.wrapping_add(1);
                let (a, b) = (n >> 16 & 0xff, n >> 8 & 0xff);
                let host = format!("203.{a}.{b}.{}", n & 0xff);
                let mut line = valid_vmess_url(&host);
                if pad > 0 {
                    line.reserve(pad + 2);
                    line.push('#');
                    line.extend(std::iter::repeat_n('p', pad));
                }
                body.push_str(&line);
                body.push('\n');
            }
            Some(Ok(bytes::Bytes::from(body)))
        })
        .take(mb);

        let mut source = ScriptedSource { chunks };
        let base = peak_mb();
        let started = std::time::Instant::now();
        let outcome = run_streaming_import(
            &mut source,
            &db,
            Some("lab"),
            &validation,
            400,
            None::<&fn(usize)>,
            if std::env::var("LEAS_LAB_DEFAULT_BUDGET").is_ok() {
                // The regression check: the shipped defaults must admit a feed
                // that the old 64 MiB ceiling truncated.
                leas_config::app_config::ImportConfig::default()
            } else {
                leas_config::app_config::ImportConfig {
                    max_feed_bytes: 0,
                    max_feed_links: 0,
                }
            },
        )
        .await;
        let wall = started.elapsed().as_secs_f64();
        println!("LAB outcome {outcome:?}");
        println!(
            "LAB feed {mb} MiB: links={} stored={} wall={wall:.1}s peak_rss {base:.0} -> {:.0} MiB ended_early={:?}",
            outcome.links,
            outcome.links,
            peak_mb(),
            outcome.ended_early.as_deref().unwrap_or("none"),
        );
        assert_eq!(
            outcome.ended_early, None,
            "an unbounded budget must not truncate a large feed",
        );
        assert!(outcome.links > 0, "the feed must import links");
    }

    /// A fetch failure must name its stage, not only the URL: reqwest's own
    /// `Display` is the top line, and the 24 persisted failures of the
    /// 2026-11-19/20 run carried nothing below it.
    #[test]
    fn a_fetch_failure_names_its_source_chain() {
        use std::fmt;

        #[derive(Debug)]
        struct Stage;
        static STAGE: Stage = Stage;
        impl fmt::Display for Stage {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("dns error: failed to lookup address")
            }
        }
        impl std::error::Error for Stage {}

        #[derive(Debug)]
        struct Top;
        impl fmt::Display for Top {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("error sending request for url (https://example.com)")
            }
        }
        impl std::error::Error for Top {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&STAGE)
            }
        }

        let text = describe_error(&Top);
        assert!(
            text.contains("error sending request for url (https://example.com)"),
            "{text}"
        );
        assert!(
            text.contains("caused by: dns error: failed to lookup address"),
            "the stage must survive into the persisted text: {text}"
        );
    }
}
