use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use leas_config::import_export::{ParsedProfile, ValidationSummary};
use leas_core::grpc_client;
use leas_core::speed_test::TestType;
use leas_native::telemetry::{TraceEvent, TraceKind, TraceSecurity};

/// Re-export `EndpointRow` as `EndpointRow` for backward compatibility.
pub use leas_db::models::EndpointRow;
use leas_db::models::HostType;
use leas_proto::proto_spec::ProtocolKind;

/// One traced native-core connection leg, fed by `CoreEvent::NativeTrace`.
#[derive(Debug, Clone)]
pub struct NativeActivityEntry {
    pub conn_id: u64,
    pub opened_ms: i64,
    pub kind: TraceKind,
    pub dest: String,
    pub protocol: String,
    pub transport: String,
    pub security: TraceSecurity,
    pub up: u64,
    pub down: u64,
    pub closed: bool,
    pub duration_ms: u64,
    pub error: Option<String>,
}

/// Session-only trace log (not persisted): open legs plus recent finished
/// ones, with session totals. Capped — oldest entries fall off the front.
#[derive(Debug, Clone)]
pub struct NativeActivityLog {
    pub entries: VecDeque<NativeActivityEntry>,
    cap: usize,
    pub total_up: u64,
    pub total_down: u64,
    pub open_count: usize,
    pub fail_count: usize,
}

impl NativeActivityLog {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            cap: cap.max(1),
            total_up: 0,
            total_down: 0,
            open_count: 0,
            fail_count: 0,
        }
    }

    /// Record one trace event. `Opened` pushes a fresh row; `Closed` finds
    /// the matching row from the back (conn ids are near-monotonic).
    pub fn record(&mut self, event: &TraceEvent) {
        match event {
            TraceEvent::Opened(opened) => {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis().try_into().unwrap_or(i64::MAX));
                self.entries.push_back(NativeActivityEntry {
                    conn_id: opened.conn_id,
                    opened_ms: now_ms,
                    kind: opened.kind,
                    dest: opened.dest.to_string(),
                    protocol: opened.protocol.to_string(),
                    transport: opened.transport.to_string(),
                    security: opened.security,
                    up: 0,
                    down: 0,
                    closed: false,
                    duration_ms: 0,
                    error: None,
                });
                self.open_count += 1;
            }
            TraceEvent::Closed(closed) => {
                let row = self
                    .entries
                    .iter_mut()
                    .rev()
                    .find(|entry| entry.conn_id == closed.conn_id && !entry.closed);
                match row {
                    Some(entry) => {
                        entry.up = closed.up_bytes;
                        entry.down = closed.down_bytes;
                        entry.duration_ms = closed.duration_ms;
                        entry.error.clone_from(&closed.error);
                        entry.closed = true;
                        self.open_count = self.open_count.saturating_sub(1);
                    }
                    None => {
                        // Close without a matching open (dropped open event):
                        // keep a ghost closed row so the counters stay exact.
                        self.entries.push_back(NativeActivityEntry {
                            conn_id: closed.conn_id,
                            opened_ms: 0,
                            kind: TraceKind::Tcp,
                            dest: String::new(),
                            protocol: String::new(),
                            transport: String::new(),
                            security: TraceSecurity::Plain,
                            up: closed.up_bytes,
                            down: closed.down_bytes,
                            closed: true,
                            duration_ms: closed.duration_ms,
                            error: closed.error.clone(),
                        });
                    }
                }
                self.total_up = self.total_up.saturating_add(closed.up_bytes);
                self.total_down = self.total_down.saturating_add(closed.down_bytes);
                if closed.error.is_some() {
                    self.fail_count += 1;
                }
            }
            // A leg refused before the relay never became a ring row; the
            // session failure counter still sees it.
            TraceEvent::Failed(_) => {
                self.fail_count += 1;
            }
        }
        while self.entries.len() > self.cap {
            let dropped = self.entries.pop_front();
            if dropped.is_some_and(|entry| !entry.closed) {
                self.open_count = self.open_count.saturating_sub(1);
            }
        }
    }

    /// Start a fresh native session: drop every row, zero every counter,
    /// keep the configured cap.
    ///
    /// The native session task is aborted on disconnect, so its final
    /// `Disconnected` can be lost; without an explicit reset the next
    /// session would render the previous one's rows and session totals.
    pub fn reset(&mut self) {
        self.entries.clear();
        self.total_up = 0;
        self.total_down = 0;
        self.open_count = 0;
        self.fail_count = 0;
    }

    /// Close out every still-open row: the session ended.
    ///
    /// A native shutdown can drop the in-flight `Closed` traces (the session
    /// task is aborted mid-copy), which would leave those connections
    /// rendered live forever. Byte totals stay as last observed — the close
    /// event that would have carried them never arrived.
    pub fn close_out_open(&mut self) {
        if self.open_count == 0 {
            return;
        }
        for entry in self.entries.iter_mut().filter(|entry| !entry.closed) {
            entry.closed = true;
        }
        self.open_count = 0;
    }
}

/// Top pane's tabs (spec D2): the table, the per-host sniffer, the
/// subscription sources table, the log viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane1Tab {
    Profiles,
    Sniffer,
    Dns,
    Sources,
    Logs,
}

impl Pane1Tab {
    pub const ALL: &'static [Self] = &[
        Self::Profiles,
        Self::Sniffer,
        Self::Dns,
        Self::Sources,
        Self::Logs,
    ];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Profiles => Self::Sniffer,
            Self::Sniffer => Self::Dns,
            Self::Dns => Self::Sources,
            Self::Sources => Self::Logs,
            Self::Logs => Self::Profiles,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Profiles => Self::Logs,
            Self::Sniffer => Self::Profiles,
            Self::Dns => Self::Sniffer,
            Self::Sources => Self::Dns,
            Self::Logs => Self::Sources,
        }
    }
}

/// Sparkline history length: 60 one-second samples.
pub const RATE_SAMPLES: usize = 60;

/// One second of session-wide traffic, for the mirrored sparklines.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RateSample {
    /// Remote → client bytes in this second.
    pub down: u64,
    /// Client → remote bytes in this second.
    pub up: u64,
}

/// Session-only state behind the `Sniffer` tab (spec 2026-11-03, D5/D7).
///
/// The snapshot is cumulative; this keeps the previous total to turn each
/// 1 s sample into a rate. Cleared on a new native session and frozen on
/// disconnect (no samples arrive).
#[derive(Debug)]
pub struct SnifferState {
    /// Latest per-host snapshot, already sorted by total bytes.
    pub latest: Option<leas_native::telemetry::SnifferSnapshot>,
    /// Ring of 1 s rates, oldest overwritten first.
    pub samples: [RateSample; RATE_SAMPLES],
    /// Next write slot in `samples`.
    head: usize,
    /// Samples written, capped at [`RATE_SAMPLES`].
    pub filled: usize,
    /// Cumulative session totals at the previous sample.
    prev_total: (u64, u64),
}

impl Default for SnifferState {
    fn default() -> Self {
        Self {
            latest: None,
            samples: [RateSample::default(); RATE_SAMPLES],
            head: 0,
            filled: 0,
            prev_total: (0, 0),
        }
    }
}

impl SnifferState {
    /// Ingest one snapshot and push the rate it implies.
    pub fn record(&mut self, snapshot: leas_native::telemetry::SnifferSnapshot) {
        let total = snapshot.hosts.iter().fold((0u64, 0u64), |(down, up), row| {
            (down.saturating_add(row.down), up.saturating_add(row.up))
        });
        let sample = RateSample {
            down: total.0.saturating_sub(self.prev_total.0),
            up: total.1.saturating_sub(self.prev_total.1),
        };
        self.prev_total = total;
        self.samples[self.head] = sample;
        self.head = (self.head + 1) % RATE_SAMPLES;
        self.filled = (self.filled + 1).min(RATE_SAMPLES);
        self.latest = Some(snapshot);
    }

    /// The most recent second's rates.
    #[must_use]
    pub fn rates(&self) -> RateSample {
        if self.filled == 0 {
            return RateSample::default();
        }
        self.samples[(self.head + RATE_SAMPLES - 1) % RATE_SAMPLES]
    }

    /// Oldest sample first, newest last.
    pub fn samples_iter(&self) -> impl Iterator<Item = &RateSample> {
        let start = if self.filled == RATE_SAMPLES {
            self.head
        } else {
            0
        };
        self.samples[start..]
            .iter()
            .chain(self.samples[..start].iter())
            .take(self.filled)
    }

    /// Drop the session's data (a new native session started).
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Bottom pane's tabs (spec §14): the static details panel, the merged
/// metrics view, and the job queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane2Tab {
    Details,
    Metrics,
    Tasks,
}

impl Pane2Tab {
    pub const ALL: &'static [Self] = &[Self::Details, Self::Metrics, Self::Tasks];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Details => Self::Metrics,
            Self::Metrics => Self::Tasks,
            Self::Tasks => Self::Details,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Details => Self::Tasks,
            Self::Metrics => Self::Details,
            Self::Tasks => Self::Metrics,
        }
    }
}

/// Which pane currently owns the keyboard (spec D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusedPane {
    Pane1,
    Pane2,
}

impl FocusedPane {
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Pane1 => Self::Pane2,
            Self::Pane2 => Self::Pane1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogLine {
    pub level: compact_str::CompactString,
    pub target: compact_str::CompactString,
    pub message: Arc<str>,
    /// Session-only structured-field rendering. Rendered by the Logs panel and
    /// never persisted.
    pub detail: Option<String>,
    pub timestamp_nanos: i64,
}

/// Right pane content in the Settings split view.
#[derive(Debug, Clone)]
pub enum SplitRightPane {
    Form {
        section: SettingsSection,
        fields: Vec<(String, String)>,
        focus_index: usize,
        form_errors: HashMap<String, String>,
    },
    RoutingList {
        selected: usize,
    },
    RoutingForm {
        rule_id: Option<String>,
        fields: Vec<(String, String)>,
        focus_index: usize,
        form_errors: HashMap<String, String>,
    },
}

/// Which pane has focus in the Settings split view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitFocus {
    Tree,
    Right,
}

/// Sub-modes for the Settings panel.
#[derive(Debug, Clone)]
pub enum SettingsMode {
    Split {
        focus: SplitFocus,
        right: SplitRightPane,
    },
}

/// The Settings section list (spec D2): a flat, filterable row list.
///
/// `selected` is an index into the `SETTINGS_TREE` leaves in document order,
/// so expansion and filtering never move the selection onto a different
/// section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SectionList {
    /// Selected leaf, as a `SETTINGS_TREE` leaf index.
    pub selected: usize,
    /// Per-group expansion; a missing entry means expanded.
    pub expanded: Vec<bool>,
}

impl SectionList {
    /// A group is expanded unless it was explicitly collapsed.
    #[must_use]
    pub fn is_expanded(&self, group: usize) -> bool {
        self.expanded.get(group).copied().unwrap_or(true)
    }

    /// Toggle one group's expansion.
    pub fn toggle_expanded(&mut self, group: usize) {
        let current = self.is_expanded(group);
        if self.expanded.len() <= group {
            self.expanded.resize(group + 1, true);
        }
        self.expanded[group] = !current;
    }
}

/// The Settings search bar (spec D8): the query and whether the bar owns the
/// keyboard. Session-only; reset by `enter_settings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsSearch {
    pub query: String,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSection {
    Gui,
    Inbound,
    Routing,
    Dns,
    SystemProxy,
    Tun,
    Mux,
    SpeedTest,
    Logging,
    RouteProbes,
    Heartbeat,
}

impl std::fmt::Display for SettingsSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gui => write!(f, "GUI"),
            Self::Inbound => write!(f, "Inbound"),
            Self::Routing => write!(f, "Routing"),
            Self::Dns => write!(f, "DNS"),
            Self::SystemProxy => write!(f, "System Proxy"),
            Self::Tun => write!(f, "TUN"),
            Self::Mux => write!(f, "Mux"),
            Self::SpeedTest => write!(f, "Speed Test"),
            Self::Logging => write!(f, "Logging"),
            Self::RouteProbes => write!(f, "Route Probes"),
            Self::Heartbeat => write!(f, "Heartbeat"),
        }
    }
}

/// Enrichment data for one endpoint (inbound host), computed lazily in the
/// background by `ops::enrich`. Survives profile reloads (`AppState.endpoint_info`).
#[derive(Debug, Clone, Default)]
pub struct EndpointInfo {
    /// DNS resolution of the inbound host (or the host itself when it is an IP).
    pub resolved_ips: std::sync::Arc<[std::net::IpAddr]>,
    /// ISO-3166 alpha-2 country of the inbound IP from mmdb; None = unknown/not found.
    pub country: Option<String>,
    /// ip/cidr whitelist membership of the resolved IP (IPv4-only).
    pub host_features: leas_host_features::HostFeatures,
    /// None = no SNI in config or checker not loaded.
    pub sni_whitelisted: Option<bool>,
    /// Exit IP parsed from real-ping `ip_info`.
    pub outbound_ip: Option<std::net::IpAddr>,
    /// ISO-3166 alpha-2 of `outbound_ip`.
    pub outbound_country: Option<String>,
    /// Unix secs of DNS resolution; None = IP host (static, never expires).
    pub resolved_at_secs: Option<i64>,
}

impl EndpointInfo {
    /// Endpoint CIDR verdict (exact-IP or CIDR list): the ONE spelling the
    /// grid's Address green and the Details whitelist token both read.
    #[must_use]
    pub const fn cidr_hit(&self) -> bool {
        self.host_features.ip_whitelisted || self.host_features.cidr_whitelisted
    }

    /// Endpoint SNI verdict for the Details token. The grid does NOT read
    /// this: its Protocol/Config green is the representative link's verdict,
    /// memoised in `AppState` (see profiles).
    #[must_use]
    pub fn sni_hit(&self) -> bool {
        self.sni_whitelisted.unwrap_or(false) || self.host_features.sni_whitelisted
    }
}

/// Which Source form the Sources tab opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceFormKind {
    /// A proxy subscription group (`groups`).
    #[default]
    Subscription,
    /// A DNS resolver list (`dns_sources`).
    Dns,
}

/// Tracks what the UI is currently showing.
#[derive(Debug, Clone)]
pub enum AppMode {
    /// The main profile list
    List,
    /// Help overlay
    Help,
    Settings {
        mode: SettingsMode,
    },
    /// Adding a new server
    AddServer {
        /// Selected protocol kind (None while protocol picker shown)
        protocol: Option<leas_proto::proto_spec::ProtocolKind>,
        /// Raw form field values: map of field key -> current input
        fields: Vec<(String, String)>,
        /// Index of the focused field
        focus_index: usize,
        /// Per-field validation errors
        form_errors: HashMap<String, String>,
        /// Cursor of the protocol picker, owned by this screen so the
        /// Profiles page selection is never shared with it (issue 048).
        picker_index: usize,
    },
    EditServer {
        protocol_id: i64,
        /// The edited profile's protocol kind, captured when the form opened.
        /// The form re-derives its layout from this on every key; re-reading it
        /// from the database per keystroke was a round trip per key press.
        proto_kind: ProtocolKind,
        fields: Vec<(String, String)>,
        focus_index: usize,
        /// Per-field validation errors
        form_errors: HashMap<String, String>,
    },
    /// Import URL from paste
    ImportUrl {
        input: String,
        error: Option<String>,
    },
    /// Add/edit a source (Sources tab). None = adding. `kind` selects the
    /// proxy-subscription or the DNS-resolver form behind the same renderer.
    GroupForm {
        group_id: Option<String>,
        kind: SourceFormKind,
        fields: Vec<(String, String)>,
        focus_index: usize,
        form_errors: HashMap<String, String>,
    },
    /// Speed test menu overlay
    SpeedTestMenu {
        selected: usize,
    },
    /// Page state-filter popup. `selected` is the highlighted state row;
    /// `pending` holds uncommitted mask edits until Enter/s.
    FilterPopup {
        selected: usize,
        pending: u8,
    },
    ExportScope {
        selected: usize,
    },
    ExportDestination {
        scope: leas_db::export::ExportScope,
        selected: usize,
    },
    ExportPath {
        scope: leas_db::export::ExportScope,
        input: String,
        overwrite: bool,
        error: Option<String>,
    },
    /// Batch import multiple share URLs
    BatchImport {
        /// Parsed/split profiles for each URL
        results: Vec<BatchImportItem>,
        /// Current scroll position
        scroll: usize,
    },
    /// Target filter picker overlay for the logs tab.
    TargetPicker {
        selected: usize,
    },
}

/// A single item in a batch import list.
#[derive(Debug, Clone)]
pub struct BatchImportItem {
    pub url: String,
    pub profile: Option<ParsedProfile>,
    pub error: Option<String>,
    pub imported: bool,
}

/// Events from the core process manager to the UI event loop.
#[derive(Debug, Clone)]
pub enum CoreEvent {
    Connected,
    Disconnected,
    Error(String),
    StatsUpdate {
        protocol_id: i64,
        today_up: i64,
        today_down: i64,
        total_up: i64,
        total_down: i64,
    },
    /// System stats update from gRPC.
    SysStatsUpdate(grpc_client::SysStats),
    /// A per-connection trace event from the in-process native core.
    NativeTrace(TraceEvent),
    /// A DNS source refresh or resolver test wrote new rows; reload the
    /// sources/resolvers and reinstall the pool.
    DnsChanged,
    /// The DNS latency test finished (or was stopped): clear the meters and
    /// let the job scheduler advance.
    DnsTestDone,
    /// Heartbeat asks the UI task for one Real Test on a link. The actor has
    /// no `AppState`, so every mutation is a request the loop applies.
    HeartbeatProbeRequest {
        endpoint_id: i64,
        protocol_id: i64,
    },
    /// Heartbeat asks the UI task to switch the active link to a candidate it
    /// just verified. The loop owns the decision; the UI task owns the
    /// mutation (disconnect, pin the protocol, connect).
    HeartbeatSwitch {
        endpoint_id: i64,
        protocol_id: i64,
        /// The session generation the decision was made in; the handler
        /// ignores a request from an older generation.
        generation: u64,
    },
    /// One per-host accounting snapshot from the in-process native core
    /// (emitted once a second for the Sniffer pane). Boxed: the inline
    /// `SmallVec` would otherwise dominate every `CoreEvent`.
    SnifferSample(Box<leas_native::telemetry::SnifferSnapshot>),
    /// A log line from the core process stderr.
    LogLine {
        level: String,
        target: String,
        message: String,
        timestamp_nanos: i64,
    },
    /// A log line from the TUI internals via tracing.
    ///
    /// `timestamp_nanos` is the EVENT time, not the time the UI task drained
    /// the channel. It has to be: this event and the heed poll are two
    /// deliveries of the same lines, reconciled by one watermark
    /// (`AppState::last_seen_log_ns`). A drain-time stamp runs AHEAD of the
    /// event times, so the poll would skip everything still in flight — the
    /// 2026-09-27 Windows dump shows that as lines out of order by up to 55
    /// seconds.
    ///
    /// `persisted` says whether this line's copy in the heed store is accounted
    /// for — true from the tracing layer and `log_trace`, which both write to
    /// it; false from `log_activity`, which is session-only by design. Only a
    /// `true` may advance the watermark: the poll reads the heed stream, so a
    /// session-only line moving it forward would step over every unread info+
    /// line behind it and lose them for good.
    TuiLog {
        target: Arc<str>,
        level: Arc<str>,
        message: Arc<str>,
        /// Session-only rendering of every structured field the tracing layer
        /// captured, INCLUDING `db.params`. It deliberately does not go into
        /// `LogMessage`: bind values are application data and one of ours
        /// (`protocols.config`) carries credentials.
        detail: Option<String>,
        timestamp_nanos: i64,
        persisted: bool,
    },
    SubscriptionsUpdated {
        group_id: String,
        count: usize,
        error: Option<String>,
        summary: ValidationSummary,
    },
    /// Fresh profile rows computed OFF the UI task (a `SubscriptionsUpdated`
    /// reload at 10k+ endpoints takes seconds — awaiting it inline froze
    /// input/render after every update). `generation` must equal the request
    /// (`AppState::reload_gen`); a stale load superseded by a newer reload is
    /// dropped rather than clobbering fresher rows.
    ProfilesRowsReady {
        generation: u64,
        rows: Vec<EndpointRow>,
        /// Page position/count the rows belong to (footer + navigation).
        meta: leas_db::profiles_query::PageMeta,
    },
    /// The background retention pass reclaimed endpoints whose newest link
    /// aged past the retention window. The page the user is looking at may
    /// have lost rows, so it must be re-read (nothing else invalidates it:
    /// the purge runs off the event loop).
    RetentionPurged {
        count: usize,
    },
    /// The background capability sweep persisted new protocol verdicts.
    CapabilitySwept {
        changed: usize,
    },
    /// Smart Endpoints Compact finished OFF the event loop (`ops::compact`):
    /// a whole-table scan plus the merges would freeze input/render inline
    /// (the same reason `ProfilesRowsReady` exists). The report text lands in
    /// the actions panel, and the loaded page must be re-read — merges delete
    /// endpoints.
    CompactFinished {
        merged: usize,
        text: String,
    },
    /// The DNS-retry scan (also off the loop) found the unresolved hosts. The
    /// UI task dispatches the actual lookups — `spawn_dns_resolve_host` needs
    /// `&mut AppState` (session caches, scheduler gates).
    DnsRetryTargets {
        /// `(endpoint_id, host, active-protocol SNI)` per unresolved DNS host.
        targets: Vec<(i64, String, Option<String>)>,
    },
    /// The DNS retry's last leader lookup finished: the maintenance meters can
    /// come down.
    MaintenanceDone,
    /// Result from a speed test operation. `endpoint_id` + `protocol_id`
    /// together address exactly one `ProfileStats` row: protocol rows are
    /// shared across endpoints (identity dedup excludes host/port), so a
    /// protocol-only key would write the result onto the first endpoint that
    /// happens to own the protocol.
    SpeedTestResult {
        endpoint_id: i64,
        protocol_id: i64,
        test_type: TestType,
        latency_ms: Option<u64>,
        /// The TRANSPORT span in ms — the time to establish the endpoint's
        /// transport (spec `2026-10-21-merged-test-pipeline-design` D2).
        ///
        /// It is INDEPENDENT of `latency_ms`: a merged probe produces both in
        /// one pass, and the transport span survives a failure (the transport
        /// was alive, the config was not). `None` when the transport stage did
        /// not complete.
        transport_ms: Option<u64>,
        speed_bps: Option<u64>,
        ip_info: Option<String>,
        error: Option<String>,
        /// The purge verdict this failure earns, from the probe's typed
        /// evidence (`ops::purge::reason_for`). `None` for every path that did
        /// not classify one — including the batch, which stages its own result
        /// and never routes the verdict through this event.
        purge: Option<leas_db::models::PurgeReason>,
        /// The failure marker's KIND, when the failure's own class of evidence
        /// decides it rather than the test type.
        ///
        /// A merged probe whose TRANSPORT stage failed writes the `[fast]`
        /// marker (spec D1's "not measurable" outcome) even though it was a
        /// real probe: the transport never came up, so the row is a transport
        /// failure, not a config verdict — and the purge classifier and
        /// `remove_failed_servers` read the kind as a verdict. `None` = the
        /// test type decides.
        marker_kind: Option<leas_db::models::ProfileErr>,
        /// What the PROTOCOL stage saw of the server's ack (spec D3), from
        /// the batch's merged probe. `None` for every other path (a TCP
        /// handshake never reaches a protocol phase, and the single Real
        /// Test's event carries the flag through its own field).
        auth_ack: Option<leas_native::protocol::AuthAck>,
        /// The typed `(stage, cause)` pair this failure earned (spec
        /// `2026-11-19-probe-truth` S1). `None` for a success and for the
        /// synthetic failures that never reached a probe; a real-probe failure
        /// carries what the engine classified.
        failure: Option<(leas_db::models::FailureStage, leas_db::models::FailureCause)>,
    },
    /// A host resolved: every endpoint in the list had its name-class marker
    /// cleared by the resolver (spec `2026-11-19-probe-truth` S4). The state
    /// handler refreshes the derived ordering keys and repaints.
    NamesResolved {
        endpoint_ids: Vec<i64>,
    },
    /// Update the displayed test type for a profile without triggering cleanup.
    /// Used by `batch_then_real_ping` to switch from TcpPing→RealPing emoji.
    /// Endpoint-scoped for the same reason as `SpeedTestResult`: the protocol
    /// row is shared, the (endpoint, protocol) pair is the unique link.
    TestTypeUpdate {
        endpoint_id: i64,
        protocol_id: i64,
        test_type: TestType,
    },
    /// The batch's terminal signal: every probe has settled, the writer is
    /// flushed and the sweeps have run. Replaces the per-settle progress event
    /// (a feed-wide batch sent ~34k of them, and the shared `Arc<BatchMeters>`
    /// already publishes everything they carried).
    BatchEnded,
    ExportFinished {
        report: Option<crate::ops::export::ExportReport>,
        error: Option<String>,
    },
    /// Background whitelist files loaded; carries the ready checker.
    HostFeaturesLoaded(Arc<leas_host_features::HostFeaturesChecker>),
    /// Background enrichment (DNS resolve / geo lookup / whitelist / outbound)
    /// produced fresh data for one endpoint.
    EndpointInfoUpdated {
        endpoint_id: i64,
        info: EndpointInfo,
    },
    /// Resolve one DNS endpoint's inbound host, carrying the endpoint facts
    /// instead of an id to look up.
    ///
    /// The batch plans every endpoint in the feed but the UI holds only the
    /// loaded page, so a trigger that resolves "the endpoint by id" silently
    /// does nothing for every endpoint outside that page — which is how a
    /// feed-wide run left DNS hosts `[name]` while it persisted their exit IPs.
    /// The batch already has these facts (`PlanLink.endpoint`), so it sends them.
    DnsResolveRequest {
        endpoint_id: i64,
        host: String,
        host_type: HostType,
        /// The link's SNI, when the protocol row was loaded. `None` skips the
        /// SNI whitelist check for this pass (it is re-run on every launch).
        sni: Option<String>,
    },
    /// Native-core routing decision/probe event (surfaced in Actions Log).
    Route(leas_route::events::RouteEvent),
}

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    DeleteProfile(i64),
    DeleteProfiles(Vec<i64>),
    DeleteGroup(String),
    DeleteDnsSource(String),
    ClearGroup(String),
    ClearLogs,
    PurgeLogsDatabase,
    ClearStats,
    Quit,
    /// Settings popup holds unsaved form edits; `y` discards them and closes.
    DiscardSettings,
}

/// Live meters for one probe level: candidates known so far,
/// settles done, and a sampled rate for the remaining-time estimate.
///
/// `u32`, not `u16`: a batch plans every link in the feed, and a feed can exceed
/// 65,535 links. A level's `total` grows as the pipeline makes items known —
/// it can only grow, and `done` counts items already in `total`.
#[derive(Debug, Default)]
pub struct PhaseMeters {
    pub total: AtomicU32,
    pub done: AtomicU32,
    /// results/s × 1000, sampled at most once per second by the batch task.
    /// 0 = no sample yet (the bar renders `--` rather than a wrong estimate).
    pub rate_milli: AtomicU32,
}

impl PhaseMeters {
    /// Remaining seconds at the sampled rate; `None` when the phase has no
    /// denominator yet, is complete, or has no rate sample.
    #[must_use]
    pub fn eta_secs(&self) -> Option<u64> {
        let total = self.total.load(std::sync::atomic::Ordering::Relaxed);
        let done = self.done.load(std::sync::atomic::Ordering::Relaxed);
        let rate = self.rate_milli.load(std::sync::atomic::Ordering::Relaxed);
        if total == 0 || done >= total || rate == 0 {
            return None;
        }
        Some(u64::from(total - done) * 1000 / u64::from(rate))
    }
}

/// Per-batch meters: the plan walk and the probe level.
///
/// Written by the batch task and read by the render path, which is why there is
/// no per-result progress event — a feed-wide batch sent ~34k of them, and each
/// described state this shared `Arc` already carries.
#[derive(Debug, Default)]
pub struct BatchMeters {
    /// Pages of the plan walk, for the "planning" state of the test bar.
    pub plan_pages_done: AtomicU32,
    pub plan_pages_total: AtomicU32,
    /// The merged test pipeline has ONE probe level, so ONE bar: the old
    /// `fast`/`real` pair collapsed into a single pair of counters.
    /// The maintenance meters (`MaintMeters`) are untouched.
    pub main: PhaseMeters,
}

/// Meters for the maintenance commands (`ops::compact`), read by the same
/// progress surfaces the batch drives — the status bar's counters and the
/// Actions-Log bars, relabelled `Name` / `Comp`.
///
/// `scan` covers the whole-table walk both commands start with (the merge
/// phase's planning equivalent); `name` counts the DNS lookups of a retry run;
/// `comp` counts the endpoint merges of a compact run.
#[derive(Debug, Default)]
pub struct MaintMeters {
    pub scan: Arc<PhaseMeters>,
    pub name: Arc<PhaseMeters>,
    pub comp: Arc<PhaseMeters>,
}

/// Meters for the `Fill Exit IPs` command — its own progress surface.
///
/// The fill is not a batch: it never probes and never writes a real delay, so
/// it does not share the batch's counters. It has its own bar (labelled
/// `Look`) and its own three counts, because "the fill finished" is not one
/// number: a link's exit IP was fetched, refused by every provider, or the
/// fetch itself failed and the link is worth another try.
#[derive(Debug, Default)]
pub struct FillMeters {
    /// The links the fill is walking.
    pub look: Arc<PhaseMeters>,
    /// The links whose exit IP was fetched.
    pub ok: Arc<PhaseMeters>,
    /// The links every provider refused (a rate limit, a quota).
    pub fail: Arc<PhaseMeters>,
    /// The links whose fetch failed in a way another attempt could fix (a
    /// transport error, a timeout).
    pub retry: Arc<PhaseMeters>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use leas_native::telemetry::{HostStat, SnifferSnapshot};
    use smallvec::SmallVec;

    fn snapshot_with(rows: &[(&str, u64, u64)]) -> SnifferSnapshot {
        SnifferSnapshot {
            hosts: rows
                .iter()
                .map(|(host, up, down)| HostStat {
                    host: compact_str::CompactString::new(*host),
                    up: *up,
                    down: *down,
                    conns: 1,
                    failed: 0,
                    outbound: None,
                })
                .collect::<SmallVec<[HostStat; 16]>>(),
            ..SnifferSnapshot::default()
        }
    }

    #[test]
    fn rates_are_the_delta_between_consecutive_snapshots() {
        let mut state = SnifferState::default();
        state.record(snapshot_with(&[("a.example", 10, 100)]));
        state.record(snapshot_with(&[("a.example", 30, 180)]));
        assert_eq!(state.rates(), RateSample { down: 80, up: 20 });
    }

    #[test]
    fn the_sample_ring_keeps_sixty_oldest_first() {
        let mut state = SnifferState::default();
        // Cumulative totals whose per-second deltas are 10, 20, 30, …
        for i in 1..=RATE_SAMPLES as u64 + 5 {
            let total = 5 * i * (i + 1);
            state.record(snapshot_with(&[("a.example", total, 0)]));
        }
        assert_eq!(state.filled, RATE_SAMPLES);
        let samples: Vec<_> = state.samples_iter().copied().collect();
        assert_eq!(samples.len(), RATE_SAMPLES);
        // The first five were evicted; the oldest survivor is sample 6.
        assert_eq!(samples[0].up, 60);
        assert_eq!(samples[RATE_SAMPLES - 1].up, 650);
    }

    #[test]
    fn reset_clears_totals_and_history() {
        let mut state = SnifferState::default();
        state.record(snapshot_with(&[("a.example", 10, 0)]));
        state.reset();
        assert!(state.latest.is_none());
        assert_eq!(state.filled, 0);
        assert_eq!(state.rates(), RateSample::default());
    }

    #[test]
    fn tabs_cycle_through_the_sniffer() {
        // DNS sits between Sniffer and Sources; Sources between DNS and Logs
        // (spec §1, 2026-11-20-dns-resolvers).
        assert_eq!(Pane1Tab::Profiles.next(), Pane1Tab::Sniffer);
        assert_eq!(Pane1Tab::Sniffer.next(), Pane1Tab::Dns);
        assert_eq!(Pane1Tab::Dns.next(), Pane1Tab::Sources);
        assert_eq!(Pane1Tab::Sources.next(), Pane1Tab::Logs);
        assert_eq!(Pane1Tab::Logs.next(), Pane1Tab::Profiles);
        assert_eq!(Pane1Tab::Profiles.prev(), Pane1Tab::Logs);
        assert_eq!(Pane1Tab::ALL.len(), 5);
    }
}
