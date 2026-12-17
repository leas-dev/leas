use leas_core::speed_test::TestType;
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Widget};

use crate::ui::FmtBuf;
use crate::ui::theme::ThemeStyles;
use crate::ui::widgets::data_table::{
    Column, ColumnWidth, DataTable, DataTableRow, DataTableState,
};
use crate::{AppState, EndpointRow, format_relative_ts, format_ts, iso_to_flag};
use std::fmt::Write as _;

// ── Display-row cache (part-2 runtime bounds) ────────────────────────────
//
// `build_display_rows` rebuilds a `Vec<DisplayRowData>` for the visible
// endpoint list every frame. Most frames' inputs are unchanged, so the rows
// are cached behind a fingerprint: structural `endpoints_gen`, the selection
// (`selected`/`selected_sub`), the connected protocol, the multi-select
// membership, each row's `expanded` flag — all cheap to compare — plus a
// dirty bitmask for the async inputs that mutate WITHOUT touching any of
// those. The bits are set by the mutation sites (`ops::events` handlers, the
// ping entry points); `build_display_rows` clears them on rebuild.

/// Rebuild because link traffic changed (a `StatsUpdate` delta landed).
pub(crate) const ROWS_DIRTY_TRAFFIC: u8 = 1 << 0;
/// Rebuild because test state changed (a `SpeedTestResult`/`TestTypeUpdate`
/// landed, or a single-ping entry point seeded `testing_details`).
pub(crate) const ROWS_DIRTY_TEST: u8 = 1 << 1;
/// Rebuild because enrichment changed (an `EndpointInfoUpdated` merge landed:
/// resolved IPs, country, outbound fields).
pub(crate) const ROWS_DIRTY_COUNTRY: u8 = 1 << 2;

/// One entry of the profiles display-row cache.
///
/// `Default` forces the first build: `gen` starts at `u64::MAX` so no real
/// `endpoints_gen` matches, and `rows` starts empty. The `expanded` vector is
/// per filtered row, compared membership-wise against the row list so a
/// single toggle invalidates without a per-row key.
pub struct DisplayRowsCache {
    pub gen_id: u64,
    pub selected_index: usize,
    pub selected_sub: Option<usize>,
    pub connected_protocol_id: Option<i64>,
    /// Sorted multi-select ids, compared membership-wise against the live set.
    pub multi_select: Vec<i64>,
    /// `expanded` flag per filtered row, in row order.
    pub expanded: Vec<bool>,
    /// Pending rebuild reasons (see `ROWS_DIRTY_*`).
    pub dirty: u8,
    /// The built rows. Behind an `Rc` so the per-frame hand-off to the
    /// renderer is a refcount bump, not a deep clone of every row's strings
    /// and sub-rows (`Rc::make_mut` still gives the selection patch its
    /// in-place path — it only copies when a previous frame's handle is
    /// somehow still alive).
    pub rows: std::rc::Rc<Vec<DisplayRowData>>,
}

impl Default for DisplayRowsCache {
    fn default() -> Self {
        Self {
            gen_id: u64::MAX,
            selected_index: usize::MAX,
            selected_sub: Some(usize::MAX),
            connected_protocol_id: Some(i64::MIN),
            multi_select: Vec::new(),
            expanded: Vec::new(),
            dirty: 0,
            rows: std::rc::Rc::new(Vec::new()),
        }
    }
}

/// Visible sub-rows inside an expanded endpoint panel. Longer variant lists
/// are windowed — the panel scrolls to follow the selected sub-row instead of
/// growing the row past the viewport (a 100-protocol endpoint used to blank
/// itself: its row was taller than the whole table).
const PANEL_MAX_ROWS: usize = 8;

/// Width of the single-row Protocol cell (the protocol kind).
const PROTOCOL_WIDTH: usize = 10;

/// Width of the single-row Config cell (`transport/security`).
const CONFIG_WIDTH: usize = 14;

/// One row of the expanded per-protocol sub-table inside an endpoint panel.
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Debug))]
struct PanelRow {
    /// "●" for the active protocol, "○" otherwise.
    marker: String,
    proto_id_hex: String,
    last_seen: String,
    last_used: String,
    /// Protocol kind (vmess, vless, …) — the endpoint-level Type column's
    /// value, which belongs to each protocol row.
    protocol_type: String,
    config_type: String,
    delay: String,
    speed: String,
    traffic: String,
    outbound: String,
    outbound_country: String,
    /// The stability ring as `successes/attempts` ("12/16"), or `—` when the
    /// link has no samples yet (spec `2026-10-09-stab-bin-design` §8). The
    /// ratio is the readable form of the ordering's `stab_bin`: it must be
    /// checkable against where the row sits, which a glyph would not be.
    stab: String,
    state: String,
}

/// A single-line endpoint row.
///
/// The expanded sub-table is drawn inside the row's own height
/// (`1 + panel_rows + 4`) by `render_expansion_panel`. `Clone` backs the
/// display-row cache's hit path. `pub` because the cache (and thus this row
/// type) lives on the crate-`pub` `AppState`.
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Debug))]
pub struct DisplayRowData {
    endpoint_id: i64,
    indicator: String,
    indicator_fg: Style,
    /// Inbound flag cell: `<flag> <ISO>` or bare `<ISO>`, `—` unknown (D14).
    inbound_flag: String,
    /// Host only (elided when the subdomain overflows); the port moved to its
    /// own column (spec §7).
    address_str: String,
    /// Right-aligned port (spec §7 col 5).
    port_str: String,
    /// Protocol kind (`vless`, `vmess`, …) — left aligned.
    protocol_str: String,
    /// Transport/security pair (`tcp/reality`, …) — left aligned.
    config_str: String,
    /// The Test cell's value slot: a 4-cell number or the bracketed problem
    /// labels.
    test_str: String,
    test_style: Style,
    /// The Fast column: the TRANSPORT measurement (spec D2).
    fast_str: String,
    fast_style: Style,
    /// The representative link's ring as `successes/attempts`, plus the
    /// success-streak suffix `·n` when the endpoint is currently Alive
    /// (spec `2026-10-20-stab-alive-design` D5) — the SAME link the Test
    /// cell describes, so the two cannot disagree about whose numbers the
    /// row shows. `—` when the ring has no samples.
    stab_str: String,
    stab_style: Style,
    /// The Speed column: the representative link's peak download rate in
    /// MiB/s — the SAME link the Test/Stab cells describe.
    speed_str: String,
    speed_style: Style,
    outbound_addr: String,
    /// Exit flag cell (D14): `<flag> <ISO>` or bare `<ISO>`, `—` unknown.
    outbound_flag: String,
    /// `+` collapsed / `-` expanded, drawn accent-bold one cell before the
    /// host (D11); `' '` when the endpoint has no variants. Carries the
    /// expandability fact that used to live in a separate `has_sub_rows` flag.
    expand_prefix: char,
    expanded: bool,
    row_style: Style,
    /// Per-column colour map (spec D12): one style per styled column.
    address_style: Style,
    inbound_flag_style: Style,
    exit_style: Style,
    port_style: Style,
    protocol_style: Style,
    config_style: Style,
    border_style: Style,
    prefix_style: Style,
    panel_selected_style: Style,
    panel_selected: Option<usize>,
    panel_ips: String,
    panel_show_ips: bool,
    panel_resolve_hint: bool,
    panel_rows: Vec<PanelRow>,
}

impl Default for DisplayRowData {
    fn default() -> Self {
        Self {
            endpoint_id: 0,
            indicator: String::new(),
            indicator_fg: Style::default(),
            inbound_flag: String::new(),
            address_str: String::new(),
            port_str: String::new(),
            protocol_str: String::new(),
            config_str: String::new(),
            test_str: String::new(),
            test_style: Style::default(),
            fast_str: String::new(),
            fast_style: Style::default(),
            stab_str: String::new(),
            stab_style: Style::default(),
            speed_str: String::new(),
            speed_style: Style::default(),
            outbound_addr: String::new(),
            outbound_flag: String::new(),
            expand_prefix: ' ',
            expanded: false,
            row_style: Style::default(),
            address_style: Style::default(),
            inbound_flag_style: Style::default(),
            exit_style: Style::default(),
            port_style: Style::default(),
            protocol_style: Style::default(),
            config_style: Style::default(),
            border_style: Style::default(),
            prefix_style: Style::default(),
            panel_selected_style: Style::default(),
            panel_selected: None,
            panel_ips: String::new(),
            panel_show_ips: false,
            panel_resolve_hint: false,
            panel_rows: Vec::new(),
        }
    }
}

impl DataTableRow for DisplayRowData {
    fn render(
        &self,
        col_xs: &[u16],
        col_widths: &[u16],
        col_order: &[usize],
        buf: &mut Buffer,
        y: u16,
        clip_bottom: u16,
        content_right: u16,
    ) {
        // A row that starts past the clip line has nothing visible to draw.
        if y >= clip_bottom {
            return;
        }
        if let Some(bg) = self.row_style.bg {
            let start = col_xs.first().copied().unwrap_or(0);
            for x in start..content_right.min(buf.area().right()) {
                if let Some(cell) = buf.cell_mut((x, y)) {
                    cell.set_style(Style::default().bg(bg));
                }
            }
        }
        for (i, &x) in col_xs.iter().enumerate() {
            // Match by LOGICAL column id: width-aware drops hide trailing
            // columns without shifting another column's meaning.
            let logical = col_order.get(i).copied().unwrap_or(i);
            let (text, style) = match logical {
                0 => (self.indicator.as_str(), self.indicator_fg),
                1 => (self.inbound_flag.as_str(), self.inbound_flag_style),
                2 => (self.address_str.as_str(), self.address_style),
                3 => (self.port_str.as_str(), self.port_style),
                4 => (self.protocol_str.as_str(), self.protocol_style),
                5 => (self.config_str.as_str(), self.config_style),
                6 => (self.fast_str.as_str(), self.fast_style),
                7 => (self.test_str.as_str(), self.test_style),
                8 => (self.stab_str.as_str(), self.stab_style),
                9 => (self.speed_str.as_str(), self.speed_style),
                10 => (self.outbound_flag.as_str(), self.row_style),
                11 => (self.outbound_addr.as_str(), self.exit_style),
                _ => ("", self.row_style),
            };
            let max_w = col_widths.get(i).copied().unwrap_or(0) as usize;
            if logical == 0 {
                // Column 0 is a 2-cell slot: the status glyph, then the gap
                // cell. The expand chevron owns that gap, so it sits directly
                // before the flag column and the host keeps its full width (it
                // used to lose a cell to the `+`/`-` marker inside Address).
                buf.set_stringn(x, y, text, max_w, style);
                if self.expand_prefix != ' ' && max_w >= 2 {
                    buf.set_stringn(
                        x + 1,
                        y,
                        self.expand_prefix.encode_utf8(&mut [0u8; 4]),
                        1,
                        self.prefix_style,
                    );
                }
            } else if logical == 2 {
                let mut host_buf = FmtBuf::<HOST_TEXT_BUF>::default();
                let host = truncate_host(text, max_w, &mut host_buf);
                buf.set_stringn(x, y, host, max_w, style);
            } else if logical == 11 && unicode_width::UnicodeWidthStr::width(text) > max_w {
                let clipped = crate::ui::textfit::truncate(text, max_w);
                buf.set_stringn(x, y, &clipped, max_w, style);
            } else {
                buf.set_stringn(x, y, text, max_w, style);
            }
        }

        if self.expanded {
            // The panel carries the sub-table's own columns, which are wider
            // than the endpoint grid. Its width is the widest of:
            //   * the grid (so the panel is never narrower than the row),
            //   * the last sub-table column that FITS the pane.
            // A label is never clipped: when the pane cannot hold all twelve
            // columns, the trailing ones drop (as the grid drops its own
            // columns), and the border follows the last one shown.
            let grid_w: u16 =
                col_widths.iter().sum::<u16>() + col_widths.len().saturating_sub(1) as u16;
            // Clamp to the table's CONTENT area — the buffer minus the
            // scrollbar column the table reserves at its right edge — not to
            // the grid's own width. The grid is narrower than the panel needs
            // (its columns are a different set), so capping at the grid left
            // the sub-table's trailing columns unrenderable.
            // `content_right` is the table's own content edge (already
            // excluding the scrollbar column), so the panel can never paint
            // over the scrollbar or past the pane.
            let avail = content_right.saturating_sub(col_xs[0]);
            let total_w = grid_w.max(avail.min(72)).min(avail);
            // Panel is 2 lines shorter than the row: it starts one line below
            // the endpoint and leaves one blank line (gap) after its bottom
            // border so it never touches the next row.
            if total_w >= 2 {
                self.render_expansion_panel(
                    buf,
                    col_xs[0],
                    y + 1,
                    self.height(0) - 2,
                    total_w,
                    self.row_style,
                    clip_bottom,
                );
            }
        }
    }

    fn height(&self, _available_width: u16) -> u16 {
        if self.expanded {
            // Two lines per variant, plus the optional IPs line and borders.
            let visible = self.panel_rows.len().min(PANEL_MAX_ROWS) as u16;
            let panel = visible * 2 + if self.panel_show_ips { 3 } else { 2 };
            1 + panel + 1
        } else {
            1
        }
    }
}

impl DisplayRowData {
    /// Rounded panel under the endpoint line: IPs line, separator, sub-table.
    /// `panel_w` is the table's actual rendered width (viewport-capped) so the
    /// panel never exceeds the buffer. The panel is clipped to `clip_bottom`:
    /// an expanded row taller than the viewport must not write past it.
    fn render_expansion_panel(
        &self,
        buf: &mut Buffer,
        x0: u16,
        y0: u16,
        panel_height: u16,
        panel_w: u16,
        row_style: Style,
        clip_bottom: u16,
    ) {
        let visible_h = clip_bottom.saturating_sub(y0);
        if visible_h == 0 {
            return;
        }
        let panel_height = panel_height.min(visible_h);
        let rect = Rect {
            x: x0,
            y: y0,
            width: panel_w,
            height: panel_height,
        };
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .render(rect, buf);

        let inner_x = x0 + 1;
        let inner_w = (panel_w - 2) as usize;

        // The resolved-IPs line belongs to domain-host endpoints; an
        // IP-literal endpoint already names its address, so the line is absent.
        if self.panel_show_ips && y0 + 1 < clip_bottom {
            let prefix = " IPs: ";
            buf.set_stringn(inner_x, y0 + 1, prefix, inner_w, row_style);
            if inner_w > prefix.len() {
                buf.set_stringn(
                    inner_x + prefix.len() as u16,
                    y0 + 1,
                    &self.panel_ips,
                    inner_w - prefix.len(),
                    row_style,
                );
            }
            if self.panel_resolve_hint {
                let hint = "(x resolve)";
                let hx = inner_x + (inner_w.saturating_sub(hint.len())) as u16;
                buf.set_stringn(hx, y0 + 1, hint, hint.len(), row_style);
            }
        }

        // Window the two-line cards to what the viewport can actually show,
        // following the selected card so long lists stay reachable.
        let total = self.panel_rows.len();
        let card_start = y0 + 1 + u16::from(self.panel_show_ips);
        let fit_cards = (clip_bottom.saturating_sub(card_start) / 2) as usize;
        let visible = total.min(PANEL_MAX_ROWS).min(fit_cards.max(1));
        let win = panel_window(total, self.panel_selected, visible);

        if total > visible {
            let mut label_buf = FmtBuf::<32>::default();
            let label = label_buf.put(format_args!(" {}-{}/{} ", win + 1, win + visible, total));
            let lx = inner_x + (inner_w.saturating_sub(label.len())) as u16;
            let border_y = y0 + panel_height.saturating_sub(1);
            if lx < buf.area().right() && border_y < clip_bottom {
                buf.set_stringn(lx, border_y, label, label.len(), row_style);
            }
        }

        // Two-line variant cards: identity/config/state and last-seen first;
        // measurements/exit second. No welded column-rule header.
        let start_y = card_start;
        let mut line1_buf = FmtBuf::<256>::default();
        let mut line2_buf = FmtBuf::<256>::default();
        for n in 0..visible {
            let pr = &self.panel_rows[win + n];
            let selected = self.panel_selected == Some(win + n);
            let y = start_y + (n as u16) * 2;
            if y >= clip_bottom {
                break;
            }
            let style = if selected {
                self.panel_selected_style
            } else {
                row_style
            };
            if selected {
                for row_y in y..(y + 2).min(clip_bottom) {
                    for x in inner_x..(inner_x + inner_w as u16) {
                        buf[(x, row_y)].set_style(style);
                    }
                }
            }
            let line1 = line1_buf.put(format_args!(
                " {} {}  {} · {} · {} · seen {} · used {}",
                pr.marker,
                pr.proto_id_hex,
                pr.protocol_type,
                pr.config_type,
                pr.state,
                pr.last_seen,
                pr.last_used
            ));
            let line2 = line2_buf.put(format_args!(
                "    real {} · stab {} · {} MiB/s · traffic {} · exit {} {}",
                pr.delay, pr.stab, pr.speed, pr.traffic, pr.outbound, pr.outbound_country
            ));
            buf.set_stringn(inner_x, y, line1, inner_w, style);
            if y + 1 < clip_bottom {
                buf.set_stringn(inner_x, y + 1, line2, inner_w, style);
            }
        }
    }
}

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    let rows: Vec<&EndpointRow> = state.filtered_profiles().collect();
    let selected = state.selected_index;
    let theme = state.theme();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    render_filter_strip(frame, chunks[0], state, theme);

    // Empty state guidance
    if rows.is_empty() {
        let msg = if state.search_query.is_empty() {
            " No profiles — press 'a' to add one ".to_string()
        } else {
            format!(" No match for \"{}\" ", state.search_query)
        };
        let paragraph = Paragraph::new(msg)
            .style(ThemeStyles::hint(theme))
            .alignment(Alignment::Center);
        frame.render_widget(paragraph, chunks[1]);
        render_footer(frame, chunks[2], state, theme);
        return;
    }

    // One display row per endpoint; the expanded panel lives inside the row.
    let display_rows = build_display_rows(&rows, selected, state, theme);

    render_data_grid(frame, chunks[1], &display_rows, selected, state, theme);
    render_footer(frame, chunks[2], state, theme);
}

const fn test_glyph(test_type: TestType) -> &'static str {
    match test_type {
        TestType::TcpPing => "↔",
        TestType::RealPing => "◎",
        TestType::SpeedTest => "⇩",
        TestType::UdpTest => "↗",
    }
}

/// Latency thresholds for the Test column: green below the warning threshold,
/// yellow at/above it, red at/above the error threshold.
const TEST_WARN_MS: i32 = 500;
const TEST_BAD_MS: i32 = 1000;

/// Compute the Test cell for one endpoint row: `[value]` with the last
/// measured delay, colored by magnitude, or the red problem labels — `[name]`
/// when the DNS name could not be resolved, `[real]`/`[fast]` when the link has
/// no clean measurement left.
///
/// The cell describes the endpoint's REPRESENTATIVE link
/// ([`EndpointRow::representative_link_index`] — the minimum of the
/// decision-16 key, the same link `compute_rank` stores the endpoint's stored
/// tier from). Selecting by `active_link()` instead (the lowest-delay MEASURED
/// link, error-blind) let a marker render on a row the ordering law had placed
/// in a measurement band: for a link with a fast latency plus a real failure
/// beside a sibling still measured clean, the cell showed `[real]` while the
/// endpoint's own tier was 1. With the representative link the cell's content
/// and the row's tier band come from one fact, so they cannot disagree.
///
/// Precedence follows the tier model (decision 16): real-err (3) ranks above
/// fast-err (4) — when both marker classes are present the deeper real check
/// wins — and DNS-unresolved (5) is the deepest, so `[name]` beats both.
fn write_test_cell(
    out: &mut String,
    row: &EndpointRow,
    resolved: bool,
    representative: Option<usize>,
    theme: &opaline::Theme,
) -> Style {
    use leas_db::models::ProfileErr;
    let representative_index = representative;
    let non_representatives_suspicious = row
        .links
        .iter()
        .enumerate()
        .filter(|(i, link)| {
            Some(*i) != representative_index
                && matches!(
                    link_state_token(row, link),
                    "Degraded" | "Failed" | "Untestable"
                )
        })
        .count();
    let representative = representative.and_then(|i| row.links.get(i));
    let representative_error = representative.and_then(|l| l.error.as_ref());
    let untestable = representative_error.is_some_and(crate::ops::ping::is_untestable_marker);
    let purged = representative.and_then(|l| l.purge_reason).map(purge_label);
    let failure = match representative_error.map(|e| e.kind) {
        Some(ProfileErr::Real | ProfileErr::Name) => Some(TestFailure::Real),
        Some(ProfileErr::Fast) => Some(TestFailure::Fast),
        None => None,
    };
    let delay = representative.and_then(|l| l.latency.real_delay);
    let approximated = representative
        .and_then(|l| row.protocols.get(&l.protocol_id))
        .is_some_and(|p| {
            leas_native::security::fingerprint::resolve_fingerprint(p.security.fp.as_deref()).1
        });
    let dest = representative.is_some_and(|link| {
        link.latency.auth == leas_db::models::AuthState::Ok.as_i64()
            && link
                .error
                .as_ref()
                .is_some_and(|e| e.stage == Some(leas_db::models::FailureStage::Target))
    });
    let style = write_test_cell_content(
        out,
        &RealCellFacts {
            dns: DnsFacts {
                is_dns: row.endpoint.is_dns(),
                resolved,
            },
            untestable,
            purged,
            failure,
            dest,
            active_delay: delay,
            transport_measured: representative.and_then(|l| l.latency.fast_delay).is_some(),
        },
        theme,
    );
    if approximated {
        out.push('~');
    }
    // The sibling-failure count rides the cell as `+{n}!`. The `+` is a
    // SEPARATOR: a bare `{n}!` fused with a delay reads as a bigger latency
    // (`218` + `1!` = `2181!`). Seven cells is the budget: the Real column is
    // 8, leaving room for a decisive auth glyph.
    if non_representatives_suspicious > 0 {
        let badge = format!("+{non_representatives_suspicious}!");
        let trimmed = out.trim_end_matches(' ').len();
        if trimmed + badge.len() <= 7 {
            out.truncate(trimmed);
            out.push_str(&badge);
            while out.len() < 7 {
                out.push(' ');
            }
        }
    }
    // Decisive auth states prefix the verdict: a failed auth is the reason
    // behind `[real]`, and an unobserved ack on an otherwise blank cell
    // says the probe never got its answer. `Unknown` never prefixes a
    // marker or a delay — a fresh verdict outranks stale auth state.
    // `Ok` needs no glyph beside a delay (the delay implies it), `·` is a
    // family fact, and blank stays blank. Skipped past the 8-cell column.
    let auth_prefix = representative.and_then(|l| l.latency.auth).and_then(|raw| {
        match leas_db::models::AuthState::from_i64(raw) {
            Some(state @ leas_db::models::AuthState::Failed) => Some(auth_glyph(state)),
            Some(state @ leas_db::models::AuthState::Unknown) if out.trim().is_empty() => {
                Some(auth_glyph(state))
            }
            _ => None,
        }
    });
    if let Some(glyph) = auth_prefix
        && out.trim().chars().count() < 8
    {
        out.insert_str(0, glyph);
    }
    style
}

/// The short name a purged link shows in place of its Test-cell content.
///
/// A purge is a statement about the row, so it outranks the delay the link
/// still carries from phase 1 — exactly as the untestable marker does. Exact
/// strings are presentation; the precedence rule is not.
#[must_use]
const fn purge_label(reason: leas_db::models::PurgeReason) -> &'static str {
    use leas_db::models::PurgeReason;
    match reason {
        PurgeReason::RealityFallback => "mitm",
        PurgeReason::CertificateMismatch => "cert",
        PurgeReason::CertificateExpired => "expired",
        PurgeReason::NotTls => "notls",
        PurgeReason::ConfigInvalid => "cfg",
        PurgeReason::TransportRejected => "http",
        PurgeReason::OriginUnreachable => "origin",
        PurgeReason::CredentialRejected => "cred",
    }
}

/// Test-failure tier for one row. Real outranks fast in the label
/// precedence (decision 16), so the two failure markers collapse into a
/// single value — `Real` when the real check failed, else `Fast`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TestFailure {
    Real,
    Fast,
}

/// The Auth cell's glyph: the quad-state success flag (spec D3).
///
/// | state | glyph | meaning |
/// |---|---|---|
/// | `ok` | `✓` | the server accepted this config |
/// | `failed` | `✗` | positive rejection evidence |
/// | `n-a` | `·` | the family has no server ack, or the engine cannot serve the row |
/// | `unknown` | `?` | the ack is possible but was not observed in time |
/// | never observed | (blank) | the row was never probed by a probe that reads the ack |
///
/// A blank is not `unknown`: "never observed" and "observed, but not in time"
/// are different facts, and a `?` on an unprobed row would claim a probe ran.
#[must_use]
pub const fn auth_glyph(state: leas_db::models::AuthState) -> &'static str {
    use leas_db::models::AuthState;
    match state {
        AuthState::Ok => "✓",
        AuthState::Failed => "✗",
        AuthState::NotApplicable => "·",
        AuthState::Unknown => "?",
    }
}

/// The Fast cell's content: the transport span, or a blank.
///
/// The Fast column is the TRANSPORT measurement (spec D2) — the time to
/// establish the endpoint's transport. It is INDEPENDENT of the Real column:
/// a row can carry a fast delay and a real failure ("the server is up, the
/// config is not"), so the marker lives in the Real column and the number
/// stays here (spec D17).
///
/// A row with no transport measurement renders blanks — a `—` would read as
/// "measured, and the value is missing", which is not the same fact.
fn write_fast_cell_content(out: &mut String, delay: Option<i32>, theme: &opaline::Theme) -> Style {
    out.clear();
    let Some(d) = delay else {
        for _ in 0..4 {
            out.push(' ');
        }
        return Style::default();
    };
    let style = if d >= TEST_BAD_MS {
        ThemeStyles::test_delay_bad(theme)
    } else if d >= TEST_WARN_MS {
        ThemeStyles::test_delay_warn(theme)
    } else {
        ThemeStyles::test_delay_ok(theme)
    };
    let mut buf = FmtBuf::<16>::default();
    // Saturate at 9999: the 4-cell column cannot spell five digits, and a
    // truncated `29751` -> `2975` would read as a measurement it never was.
    let text = buf.put(format_args!("{}", d.min(9999)));
    push_centered(out, text, 4);
    style
}

/// Compute the Fast cell for one endpoint row: the TRANSPORT measurement.
///
/// The representative link's own transport span — the SAME link the Real
/// cell describes, so the two cells are about one link and cannot disagree.
/// A link with no transport measurement (never probed, or the transport
/// stage itself failed) renders blanks: there is no number to show, and a
/// placeholder would read as a measurement.
///
/// **A `[fast]` marker SUPPRESSES the number.** The Fast column IS the
/// transport measurement, and the marker says "the transport did not come
/// up" — a number beside that marker reads as the opposite, so the row tells
/// two stories at once (the 2026-10-22 report: a 74 ms transport span beside
/// a `[fast]` marker, on a row whose last successful probe measured the
/// transport at 2,975 ms).
///
/// The suppression is at the DISPLAY because the stored measurement is not
/// wrong — it is HISTORY (an earlier attempt's span), and the law keeps
/// measurements and demotes the link instead of erasing them. The newest
/// verdict wins the cell, exactly as the Real cell's marker outranks a stale
/// delay.
///
/// **It is the INVERSE of the `[name]` suppression, and that is the point:**
/// there, the MARKER was the false fact (the probe reached the endpoint, so
/// the name DID resolve) and the measurement was true — so the marker goes.
/// Here, the marker is FRESH (the transport just failed) and the measurement
/// is STALE (an earlier attempt's span) — so the number goes. Which fact is
/// false decides which one the cell drops; dropping the live one would hide
/// a failure, and dropping the stale one would present history as health.
fn write_fast_cell(
    out: &mut String,
    row: &EndpointRow,
    representative: Option<usize>,
    theme: &opaline::Theme,
) -> Style {
    let representative = representative.and_then(|i| row.links.get(i));
    let contradicted = representative
        .and_then(|l| l.error.as_ref())
        .is_some_and(|e| e.kind == leas_db::models::ProfileErr::Fast);
    let delay = if contradicted {
        None
    } else {
        representative.and_then(|l| l.latency.fast_delay)
    };
    write_fast_cell_content(out, delay, theme)
}

/// The facts the Real cell's label precedence reads.
///
/// Grouped because there are more than three of them, and a row of bare
/// booleans is unreadable at the call site: `true, true, false` says nothing
/// about which fact is which.
struct RealCellFacts<'a> {
    /// The endpoint's DNS facts.
    ///
    /// Grouped because the two are one question — "is this name resolved?" —
    /// and the cell's precedence needs both halves of the answer: the name
    /// marker needs `is_dns` AND `!resolved` AND no transport measurement.
    dns: DnsFacts,
    /// The native engine cannot serve this row (`[n-a]`).
    untestable: bool,
    /// The purge verdict's label, when the row is a Purgatory row.
    purged: Option<&'a str>,
    /// The persisted failure marker's class, when the row carries one.
    failure: Option<TestFailure>,
    /// The server took the config and the DESTINATION did not answer (S7):
    /// `latency_auth = ok` with a target-stage failure. Rendered `[dest]` —
    /// a status, not a verdict, and not `[real]` (which says the config failed).
    dest: bool,
    /// The real measurement, when the row has one.
    active_delay: Option<i32>,
    /// The TRANSPORT measurement — the probe's stage-1 span. A DNS endpoint
    /// whose transport SUCCEEDED was reachable: the probe dialed the name and
    /// the OS resolved it. So the `[name]` marker (which says "this name does
    /// not resolve") cannot stand beside a transport measurement — the two
    /// contradict each other, and the measurement is the fresher fact (the
    /// resolution is not persisted by the probe, so the endpoint's address set
    /// can be empty while the probe reached it).
    transport_measured: bool,
}

/// The endpoint's DNS facts: is the host a NAME, and did it resolve?
#[derive(Clone, Copy)]
struct DnsFacts {
    /// The host is a DNS name (so `[name]` is a possible label).
    is_dns: bool,
    /// The name RESOLVED (the address set is not empty).
    resolved: bool,
}

impl Default for RealCellFacts<'_> {
    /// The default is a RESOLVED, testable, unmeasured row.
    ///
    /// `resolved` defaults to `true` (not the bool default): a row that says
    /// nothing about its resolution is NOT an unresolved one — the `[name]`
    /// marker needs positive evidence (an empty address set), and the caller
    /// passes that explicitly.
    fn default() -> Self {
        Self {
            dns: DnsFacts {
                is_dns: false,
                resolved: true,
            },
            untestable: false,
            purged: None,
            failure: None,
            dest: false,
            active_delay: None,
            transport_measured: false,
        }
    }
}

/// Pure Test-cell logic (no `AppState`) so the label precedence and color
/// thresholds are unit-testable.
fn write_test_cell_content(
    out: &mut String,
    facts: &RealCellFacts<'_>,
    theme: &opaline::Theme,
) -> Style {
    let bad = ThemeStyles::test_delay_bad(theme);
    if facts.dns.is_dns && !facts.dns.resolved && !facts.transport_measured {
        write_marker(out, "name");
        return bad;
    }
    if let Some(label) = facts.purged {
        write_marker(out, label);
        return bad;
    }
    if facts.untestable {
        write_marker(out, "n-a");
        return bad;
    }
    if facts.dest {
        write_marker(out, "dest");
        return bad;
    }
    let failure_label = match facts.failure {
        Some(TestFailure::Real) => Some("real"),
        Some(TestFailure::Fast) => Some("fast"),
        None => None,
    };
    if let Some(label) = failure_label {
        write_marker(out, label);
        return bad;
    }
    out.clear();
    match facts.active_delay {
        Some(d) if d >= 0 => {
            let style = if d >= TEST_BAD_MS {
                bad
            } else if d >= TEST_WARN_MS {
                ThemeStyles::test_delay_warn(theme)
            } else {
                ThemeStyles::test_delay_ok(theme)
            };
            let mut buf = FmtBuf::<16>::default();
            let text = buf.put(format_args!("{}", d.min(9999)));
            push_centered(out, text, 4);
            style
        }
        _ => {
            for _ in 0..6 {
                out.push(' ');
            }
            Style::default()
        }
    }
}

/// The derived lifecycle token for one panel link, from the same core law the
/// state table persists. No DB read: the page already holds every fact.
fn link_state_token(
    row: &leas_db::models::EndpointRow,
    link: &leas_db::models::ProfileStats,
) -> &'static str {
    use leas_linkstate::{
        EndpointFacts, FailureFact, FailureKind, LinkFacts, LinkKey, LinkView, Measurement,
        MeasurementKind, ProtocolFacts, Ring, Testability,
    };
    let protocol = row.protocols.get(&link.protocol_id);
    let testability = protocol
        .and_then(|p| {
            Testability::from_parts(
                u8::try_from(p.testability).ok()?,
                p.reason_code.and_then(|v| u16::try_from(v).ok()),
            )
            .ok()
        })
        .unwrap_or_else(Testability::unknown);
    let protocol_facts = ProtocolFacts::new(link.protocol_id.get(), testability, 0);
    let endpoint = EndpointFacts::new(
        link.endpoint_id.get(),
        row.endpoint.is_dns() && row.resolved_ips.is_empty(),
    );
    let measurement = match (link.latency.real_delay, link.latency.fast_delay) {
        (Some(delay), _) => Some(Measurement::new(MeasurementKind::Real, delay)),
        (None, Some(delay)) => Some(Measurement::new(MeasurementKind::Fast, delay)),
        (None, None) => None,
    };
    let failure = link.error.as_ref().map(|error| {
        let kind = match error.kind {
            leas_db::models::ProfileErr::Real => FailureKind::Real,
            leas_db::models::ProfileErr::Fast => FailureKind::Fast,
            leas_db::models::ProfileErr::Name => FailureKind::Name,
        };
        FailureFact::new(kind, None)
    });
    let ring = Ring::from_raw(
        link.stab_mask.cast_unsigned(),
        u8::try_from(
            link.stab_len
                .clamp(0, i64::from(leas_linkstate::facts::STAB_WINDOW)),
        )
        .unwrap_or(0),
    );
    let facts = LinkFacts::new(
        LinkKey::new(link.protocol_id.get(), link.endpoint_id.get()),
        ring,
        measurement,
        failure,
        link.purge_reason.is_some(),
        link.last_seen_at,
        false,
    );
    LinkView::new(&protocol_facts, &endpoint, &facts)
        .state()
        .label()
}

/// The panel's stability cell: `successes/attempts` from the link's ring, or
/// `—` when it has no samples yet (spec `2026-10-09-stab-bin-design` §8).
///
/// Numeric, not a glyph: the ratio is the readable form of the ordering's
/// `stab_bin` and must be checkable against where the row sits. The neutral
/// "no data" marker is deliberately not `0/0` — that reads as a measured zero.
fn stability_ratio(link: &leas_db::models::ProfileStats) -> String {
    let (successes, len) = stability_counts(link);
    if len == 0 {
        return "—".to_string();
    }
    format!("{successes}/{len}")
}

/// The ring's live `(successes, len)`, clamped the way `RankLink::new`
/// clamps it: a negative or oversized stored len is a corrupt row, never a
/// shift by >63.
fn stability_counts(link: &leas_db::models::ProfileStats) -> (u32, u8) {
    let len = u8::try_from(
        link.stab_len
            .clamp(0, i64::from(leas_db::endpoint_rank::STAB_WINDOW)),
    )
    .unwrap_or(0);
    let successes = leas_db::endpoint_rank::stab_successes(link.stab_mask.cast_unsigned(), len);
    (successes, len)
}

/// The endpoint row's Stab cell (spec `2026-10-20-stab-alive-design` D5): the
/// REPRESENTATIVE link's ring — the same link `compute_test_cell` describes —
/// as `successes/attempts`, `—` when the ring is empty.
///
/// Color thresholds: ≥80% success reads `ok`, ≥50% `warn`, below `bad` — the
/// same roles the Test cell's delay colors use, so one theme sweep covers both
/// columns. No samples is muted, not an error.
fn write_stab_cell(
    out: &mut String,
    row: &EndpointRow,
    representative: Option<usize>,
    theme: &opaline::Theme,
    streak: Option<u8>,
) -> Style {
    out.clear();
    let Some(link) = representative.and_then(|i| row.links.get(i)) else {
        return Style::default();
    };
    let (successes, len) = stability_counts(link);
    if len == 0 {
        out.push('—');
        return ThemeStyles::hint(theme);
    }
    let _ = write!(out, "{successes}/{len}");
    if let Some(streak) = streak {
        let _ = write!(out, "·{streak}");
    }
    if u32::from(len) * 4 <= successes * 5 {
        ThemeStyles::test_delay_ok(theme)
    } else if successes * 2 >= u32::from(len) {
        ThemeStyles::test_delay_warn(theme)
    } else {
        ThemeStyles::test_delay_bad(theme)
    }
}

/// The endpoint row's Speed cell: the REPRESENTATIVE link's peak download
/// rate in MiB/s — the same link the Test/Stab cells describe — `—` when it
/// was never measured.
///
/// Neutral colour: a speed number says nothing about the link's health (a
/// slow link can be perfectly reliable), so the cell reports the measurement
/// and lets the Real/Test columns carry the verdicts.
fn write_speed_cell(
    out: &mut String,
    row: &EndpointRow,
    representative: Option<usize>,
    theme: &opaline::Theme,
) -> Style {
    out.clear();
    let Some(link) = representative.and_then(|i| row.links.get(i)) else {
        return Style::default();
    };
    match link.speed_bps {
        None => Style::default(),
        Some(0) => {
            out.push('—');
            ThemeStyles::hint(theme)
        }
        Some(bps) => {
            write_speed_mibps(out, bps as u64);
            ThemeStyles::hint(theme)
        }
    }
}

/// The Speed cell's number: MiB/s with one decimal (`12.3`), 5 cells — the
/// same width the Stab cell uses and the shape v2rayN's grid shows.
///
/// The stored unit is BITS per second (the column's name is `speed_bps`), so
/// the mebibyte conversion divides by 8 first.
fn write_speed_mibps(out: &mut String, bps: u64) {
    let mib = bps as f64 / 8.0 / 1_048_576.0;
    let _ = write!(out, "{mib:.1}");
}

/// Protocol cell: the representative link's protocol kind, right aligned in
/// the fixed-width column (the header is padded to match in `GRID_COLUMNS`).
fn write_protocol_cell(out: &mut String, row: &EndpointRow, representative: Option<usize>) {
    out.clear();
    let proto = representative
        .and_then(|idx| row.links.get(idx))
        .and_then(|l| row.protocols.get(&l.protocol_id));
    let Some(proto) = proto else {
        push_right_aligned(out, "—", PROTOCOL_WIDTH);
        return;
    };
    let mut buf = FmtBuf::<32>::default();
    let kind = buf.put(format_args!("{}", proto.proto_kind));
    push_right_aligned(out, kind, PROTOCOL_WIDTH);
    // D16: an unsupported kind stays visible and carries a marker; connect
    // refuses it with `support_reason`. Config-level refusals need the loaded
    // config, so they surface on the connect attempt instead.
    if !leas_native::capability::kind_supported(proto.proto_kind)
        && let Some(pos) = out.find(' ')
    {
        out.replace_range(pos..=pos, "!");
    }
}

/// Config cell: the representative link's `transport/security` pair, left
/// aligned, with the `~` provenance marker for a substituted `ClientHello`.
fn write_config_cell(out: &mut String, row: &EndpointRow, representative: Option<usize>) {
    out.clear();
    let Some(link) = representative.and_then(|idx| row.links.get(idx)) else {
        out.push('—');
        return;
    };
    let Some(proto) = row.protocols.get(&link.protocol_id) else {
        out.push('—');
        return;
    };
    let approximated =
        leas_native::security::fingerprint::resolve_fingerprint(proto.security.fp.as_deref()).1;
    let _ = write!(
        out,
        "{}/{}{}",
        proto.transport.r#type,
        proto.security.r#type,
        if approximated { "~" } else { "" }
    );
}

/// HTTPS-family mirror ports: TLS/reality and Cloudflare's HTTPS range.
const HTTPS_MIMIC_PORTS: &[u16] = &[443, 8443, 2053, 2083, 2087, 2096];
/// Either family — a transport that can carry both plain and TLS web traffic.
const WEB_MIMIC_PORTS: &[u16] = &[
    80, 443, 8080, 8443, 8880, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096,
];

/// Ports a transport usually carries when it mimics a mainstream protocol.
///
/// This is a display hint only: it never changes ordering, testing, or the
/// stored endpoint. `tcp`/`ws`/`httpupgrade` are seen both plain and behind
/// TLS, so they use the whole web set; `grpc`/`http`/`xhttp`/`quic`/`kcp` are
/// TLS-first here (kcp is UDP-first but conventionally mirrors 443/8443).
const fn default_mimic_ports(transport: leas_proto::proto_spec::TransportType) -> &'static [u16] {
    use leas_proto::proto_spec::TransportType;
    match transport {
        TransportType::Tcp | TransportType::Ws | TransportType::HttpUpgrade => WEB_MIMIC_PORTS,
        TransportType::Grpc
        | TransportType::Http
        | TransportType::XHttp
        | TransportType::Quic
        | TransportType::Kcp => HTTPS_MIMIC_PORTS,
    }
}

/// Whether the endpoint's port is a conventional mimic port for its
/// representative link's transport.
fn is_default_mimic_port(row: &EndpointRow, representative: Option<usize>) -> bool {
    let Some(transport) = representative
        .and_then(|idx| row.links.get(idx))
        .and_then(|l| row.protocols.get(&l.protocol_id))
        .map(|p| p.transport.r#type)
    else {
        return false;
    };
    default_mimic_ports(transport).contains(&row.endpoint.port)
}

/// The representative link's success streak, when it may be shown:
/// consecutive successful real probes for a currently Alive endpoint. Any
/// other endpoint, and any link carrying a real/name error, shows no suffix
/// — the streak is a health claim, not a history.
fn representative_streak(
    row: &EndpointRow,
    representative: Option<usize>,
    state: &AppState,
) -> Option<u8> {
    use leas_db::models::ProfileErr;
    let link = representative.and_then(|i| row.links.get(i))?;
    let real_error = link
        .error
        .as_ref()
        .is_some_and(|e| matches!(e.kind, ProfileErr::Real | ProfileErr::Name));
    let fresh =
        link.last_seen_at >= leas_db::models::now_epoch().saturating_sub(state.purgatory_ttl_secs);
    let len = u8::try_from(
        link.stab_len
            .clamp(0, i64::from(leas_db::endpoint_rank::STAB_WINDOW)),
    )
    .unwrap_or(0);
    let mask = link.stab_mask.cast_unsigned();
    if real_error || !fresh || leas_db::endpoint_rank::stab_latest_ok(mask, len) != Some(true) {
        return None;
    }
    let streak = leas_db::endpoint_rank::stab_streak(mask, len);
    (streak > 0).then_some(streak)
}

#[cfg(test)]
fn compute_test_cell(row: &EndpointRow, resolved: bool, theme: &opaline::Theme) -> (String, Style) {
    let mut text = String::new();
    let representative = row.representative_link_index(!resolved);
    let style = write_test_cell(&mut text, row, resolved, representative, theme);
    (text, style)
}

#[cfg(test)]
fn test_cell_content(facts: &RealCellFacts<'_>, theme: &opaline::Theme) -> (String, Style) {
    let mut text = String::new();
    let style = write_test_cell_content(&mut text, facts, theme);
    (text, style)
}

#[cfg(test)]
fn compute_fast_cell(row: &EndpointRow, resolved: bool, theme: &opaline::Theme) -> (String, Style) {
    let mut text = String::new();
    let representative = row.representative_link_index(!resolved);
    let style = write_fast_cell(&mut text, row, representative, theme);
    (text, style)
}

#[cfg(test)]
fn compute_stab_cell(row: &EndpointRow, resolved: bool, theme: &opaline::Theme) -> (String, Style) {
    let mut text = String::new();
    let representative = row.representative_link_index(!resolved);
    let style = write_stab_cell(&mut text, row, representative, theme, None);
    (text, style)
}

#[cfg(test)]
fn compute_speed_cell(
    row: &EndpointRow,
    resolved: bool,
    theme: &opaline::Theme,
) -> (String, Style) {
    let mut text = String::new();
    let representative = row.representative_link_index(!resolved);
    let style = write_speed_cell(&mut text, row, representative, theme);
    (text, style)
}

#[cfg(test)]
fn flag_cell(iso: Option<&str>, flags_ok: bool) -> String {
    let mut text = String::new();
    write_flag_cell(&mut text, iso, flags_ok);
    text
}

#[cfg(test)]
fn protocol_cell(row: &EndpointRow, dns_unresolved: bool) -> String {
    let mut text = String::new();
    let representative = row.representative_link_index(dns_unresolved);
    write_protocol_cell(&mut text, row, representative);
    text
}

#[cfg(test)]
fn config_cell(row: &EndpointRow, dns_unresolved: bool) -> String {
    let mut text = String::new();
    let representative = row.representative_link_index(dns_unresolved);
    write_config_cell(&mut text, row, representative);
    text
}

/// Multi-hop inbound flag: the exit IP is known, the inbound set is known,
/// and the exit is not one of the inbound addresses — the traffic entered
/// at one address and left at another. No exit IP (no outbound flag either)
/// and a same-address exit are the plain cases: no highlight.
fn inbound_flag_highlight(
    inbound: &[std::net::IpAddr],
    outbound: Option<std::net::IpAddr>,
) -> bool {
    outbound.is_some_and(|out| !inbound.is_empty() && !inbound.contains(&out))
}

/// The representative link's SNI whitelist verdict: the SNI the handshake
/// presents (`extract_sni` — the enrichment owner's one law), judged by the
/// loaded checker. Memoised on `AppState` per (checker, endpoint, protocol)
/// because `link_sni`+`sni_features` allocate and this runs inside the
/// display rebuild, which must stay allocation-free after first sight.
/// No checker, no protocol, or no presentable SNI is no verdict.
fn representative_sni_whitelisted(
    state: &AppState,
    row: &EndpointRow,
    representative: Option<usize>,
) -> bool {
    let Some(checker) = &state.host_features else {
        return false;
    };
    let Some((link, proto)) = representative
        .and_then(|idx| row.links.get(idx))
        .and_then(|l| row.protocols.get(&l.protocol_id).map(|p| (l, p)))
    else {
        return false;
    };
    let key = (
        std::sync::Arc::as_ptr(checker).cast::<u8>() as usize,
        row.endpoint.id.get(),
        link.protocol_id.get(),
    );
    if let Some(hit) = state.sni_whitelist_memo.borrow().get(&key) {
        return *hit;
    }
    let hit = crate::ops::enrich::extract_sni(proto, &row.endpoint.dns_name())
        .and_then(|sni| checker.sni_features(&sni))
        .unwrap_or(false);
    let mut memo = state.sni_whitelist_memo.borrow_mut();
    // shortcut: unbounded memo would grow per distinct pair for the whole
    // session; clear at 8192 (a feed page re-derives lazily) when reached.
    if memo.len() >= 8192 {
        memo.clear();
    }
    memo.insert(key, hit);
    hit
}

/// Flag cell (D14): `<flag> <ISO>` (5 cells) when the terminal renders
/// regional-indicator emoji, bare `<ISO>` (2) when it does not. Unknown
/// country = `—`.
fn write_flag_cell(out: &mut String, iso: Option<&str>, flags_ok: bool) {
    out.clear();
    let Some(iso) = iso else {
        out.push('—');
        return;
    };
    if flags_ok {
        crate::write_iso_flag(out, iso);
        out.push(' ');
    }
    out.push_str(iso);
    truncate_in_place(out, 5);
}

/// Host cell (spec §8): a DNS name whose subdomain overflows keeps the
/// registrable domain intact and elides the subdomain's tail
/// (`verylongsub….example.com`). IP literals and overflowed hosts plain
/// right-truncate with a trailing `…`.
/// Stack room for the rewritten host: the widest Address column is 24 cells,
/// so even 4-byte glyphs and a `….example.com` suffix fit many times over.
const HOST_TEXT_BUF: usize = 128;

/// Fit `host` into `width` cells without allocating.
///
/// The common case (it already fits) is returned verbatim — the old version
/// `to_string()`ed it, one allocation per visible row per frame. A long DNS
/// name keeps its registrable domain (`….example.com`); an IP literal or a
/// pathological name is right-truncated with an ellipsis. The rewritten forms
/// go into `out`, a stack buffer.
fn truncate_host<'a>(host: &'a str, width: usize, out: &'a mut FmtBuf<HOST_TEXT_BUF>) -> &'a str {
    use unicode_width::UnicodeWidthStr;
    if host.width() <= width {
        return host;
    }
    let mut labels = host.split('.');
    let first = labels.next().unwrap_or_default();
    let mut label_count = 1usize;
    let mut all_nonempty = !first.is_empty();
    for label in labels {
        label_count += 1;
        all_nonempty &= !label.is_empty();
    }
    if label_count > 2 && all_nonempty {
        // The registrable domain is the last two labels.
        let mut tail = host.rsplitn(3, '.');
        let tld = tail.next().unwrap_or_default();
        let domain = tail.next().unwrap_or_default();
        let suffix_width = UnicodeWidthStr::width("….")
            + UnicodeWidthStr::width(domain)
            + UnicodeWidthStr::width(".")
            + UnicodeWidthStr::width(tld);
        let budget = width.saturating_sub(suffix_width);
        if budget >= 1 {
            let end = host
                .char_indices()
                .nth(budget)
                .map_or(host.len(), |(i, _)| i);
            return out.put(format_args!("{}….{domain}.{tld}", &host[..end]));
        }
    }
    // IP literal (or a pathological name): right-truncate with an ellipsis.
    let end = host
        .char_indices()
        .nth(width.saturating_sub(1))
        .map_or(host.len(), |(i, _)| i);
    out.put(format_args!("{}…", &host[..end]))
}

/// Does this terminal render regional-indicator (flag) emoji? Probed once:
/// `LEAS_NO_FLAGS`/`NO_EMOJI` force the bare-ISO fallback, a UTF-8 locale gets
/// the emoji form, anything else (ASCII locale, dumb term) gets bare ISO.
fn flags_supported() -> bool {
    use std::sync::OnceLock;
    static FLAGS: OnceLock<bool> = OnceLock::new();
    *FLAGS.get_or_init(|| {
        let disabled =
            std::env::var_os("LEAS_NO_FLAGS").is_some() || std::env::var_os("NO_EMOJI").is_some();
        if disabled {
            return false;
        }
        ["LC_ALL", "LANG", "LC_CTYPE"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .any(|v| v.to_ascii_uppercase().contains("UTF-8"))
    })
}

/// Recompute the selection-dependent fields of one cached display row.
///
/// Everything else in [`DisplayRowData`] is independent of the selection, which
/// is what lets a selection move patch two rows instead of rebuilding the list.
fn restyle_row(
    row: &mut DisplayRowData,
    index: usize,
    selected: usize,
    state: &AppState,
    theme: &opaline::Theme,
    source: &EndpointRow,
) {
    let is_connected = state.connected_protocol_id.as_ref() == Some(&source.endpoint.id.get());
    row.row_style = match (index == selected, is_connected) {
        (true, true) => ThemeStyles::table_row_connected(theme)
            .add_modifier(ratatui::style::Modifier::UNDERLINED),
        (false, true) => ThemeStyles::table_row_connected(theme),
        (true, false) => ThemeStyles::table_row_selected(theme),
        (false, false) => ThemeStyles::table_row_normal(theme),
    };
    row.panel_selected = if index == selected {
        state.selected_sub
    } else {
        None
    };
}

fn build_display_rows(
    rows: &[&EndpointRow],
    selected: usize,
    state: &AppState,
    theme: &opaline::Theme,
) -> std::rc::Rc<Vec<DisplayRowData>> {
    // Cache check (part-2 runtime bounds): reuse the previous frame's rows
    // when every input is unchanged — structural gen, the selection,
    // connection, multi-select membership, per-row expansion, and the async
    // dirty bits. All comparisons are reference/flag reads; the only per-row
    // work on a hit is the `expanded` zip.
    let mut cache = state.display_rows_cache.borrow_mut();
    // The cache key deliberately EXCLUDES the selection: only the selected row
    // and the previously selected one carry selection-dependent styling, so a
    // PgUp/PgDn/Home/End move patches two rows instead of rebuilding 40k of
    // them (~160 ms per keypress at the reported scale).
    let structurally_cached = !cache.rows.is_empty()
        && cache.gen_id == state.endpoints_gen
        && cache.connected_protocol_id == state.connected_protocol_id
        && cache.dirty == 0
        && cache.multi_select.len() == state.multi_select.len()
        && cache
            .multi_select
            .iter()
            .all(|id| state.multi_select.contains(id))
        && cache.expanded.len() == rows.len()
        && cache
            .expanded
            .iter()
            .zip(rows.iter())
            .all(|(c, r)| *c == r.expanded);
    if structurally_cached {
        let selection_changed =
            cache.selected_index != selected || cache.selected_sub != state.selected_sub;
        if selection_changed {
            let previous = cache.selected_index;
            let cached_rows = std::rc::Rc::make_mut(&mut cache.rows);
            for index in [previous, selected] {
                if index < rows.len()
                    && let Some(row) = cached_rows.get_mut(index)
                {
                    restyle_row(row, index, selected, state, theme, rows[index]);
                }
            }
            cache.selected_index = selected;
            cache.selected_sub = state.selected_sub;
        }
        return cache.rows.clone();
    }

    let cache_rows = std::rc::Rc::make_mut(&mut cache.rows);
    cache_rows.truncate(rows.len());
    cache_rows.resize_with(rows.len(), DisplayRowData::default);
    for (i, row) in rows.iter().enumerate() {
        let d = &mut cache_rows[i];
        d.endpoint_id = row.endpoint.id.get();
        let is_connected = state.connected_protocol_id.as_ref() == Some(&row.endpoint.id.get());
        let base_style = match (i == selected, is_connected) {
            (true, true) => ThemeStyles::table_row_connected(theme)
                .add_modifier(ratatui::style::Modifier::UNDERLINED),
            (false, true) => ThemeStyles::table_row_connected(theme),
            (true, false) => ThemeStyles::table_row_selected(theme),
            (false, false) => ThemeStyles::table_row_normal(theme),
        };

        // Indicator: connected → ●; else active protocol's test glyph; else the
        // first protocol under test.
        d.indicator.clear();
        if is_connected {
            d.indicator.push('●');
            d.indicator_fg = ThemeStyles::success(theme);
        } else if state.multi_select.contains(&row.endpoint.id.get()) {
            d.indicator.push('■');
            d.indicator_fg = ThemeStyles::warning(theme);
        } else {
            let active_id = row.active_link().map(|l| l.protocol_id.get());
            let glyph = active_id
                .and_then(|id| {
                    state
                        .testing_details
                        .get(&(row.endpoint.id.get(), id))
                        .copied()
                        .map(test_glyph)
                })
                .or_else(|| {
                    row.links.iter().find_map(|l| {
                        state
                            .testing_details
                            .get(&(row.endpoint.id.get(), l.protocol_id.get()))
                            .copied()
                            .map(test_glyph)
                    })
                });
            if let Some(glyph) = glyph {
                d.indicator.push_str(glyph);
            }
            d.indicator_fg = Style::default();
        }

        // Row cells: protocol and config split, both left aligned.
        let dns_unresolved = crate::ops::profiles::endpoint_dns_unresolved(state, row);
        let representative = row.representative_link_index(dns_unresolved);
        write_protocol_cell(&mut d.protocol_str, row, representative);
        write_config_cell(&mut d.config_str, row, representative);

        let info = state.endpoint_info.get(&row.endpoint.id.get());
        let resolved = !dns_unresolved;

        write_flag_cell(
            &mut d.inbound_flag,
            info.and_then(|i| i.country.as_deref()),
            flags_supported(),
        );
        // Host (raw): the Address column truncates at draw time (§8).
        row.endpoint
            .write_display_host(&row.resolved_ips, &mut d.address_str);
        d.port_str.clear();
        let _ = write!(d.port_str, "{:>6}", row.endpoint.port);
        d.port_style = if is_default_mimic_port(row, representative) {
            ThemeStyles::success(theme)
        } else {
            ThemeStyles::hint(theme)
        };
        d.test_style = write_test_cell(&mut d.test_str, row, resolved, representative, theme);
        d.fast_style = write_fast_cell(&mut d.fast_str, row, representative, theme);
        d.stab_style = write_stab_cell(
            &mut d.stab_str,
            row,
            representative,
            theme,
            representative_streak(row, representative, state),
        );
        d.speed_style = write_speed_cell(&mut d.speed_str, row, representative, theme);

        // Exit IP: the ACTIVE link's persisted real-ping IP wins (survives
        // reruns); endpoint_info is the live-enrich fallback. Both columns are
        // gated on the endpoint being RESOLVED.
        let active_outbound_ip = row.active_link().and_then(|l| l.latency.ip.as_deref());
        let info_outbound_ip = info.and_then(|i| i.outbound_ip);
        let flags_ok = flags_supported();
        let info_country = info.and_then(|i| i.outbound_country.as_deref());
        if resolved {
            if let Some(ip) = active_outbound_ip {
                write_truncate_pad(&mut d.outbound_addr, ip, 14);
            } else if let Some(ip) = info_outbound_ip {
                let mut buf = FmtBuf::<64>::default();
                let text = buf.put(format_args!("{ip}"));
                write_truncate_pad(&mut d.outbound_addr, text, 14);
            } else {
                write_truncate_pad(&mut d.outbound_addr, "—", 14);
            }
            match active_outbound_ip {
                Some(ip) => state.with_outbound_country(ip, |country| {
                    write_flag_cell(&mut d.outbound_flag, country.or(info_country), flags_ok);
                }),
                None => write_flag_cell(&mut d.outbound_flag, info_country, flags_ok),
            }
        } else {
            write_truncate_pad(&mut d.outbound_addr, "—", 14);
            write_flag_cell(&mut d.outbound_flag, None, flags_ok);
        }

        // Panel content is rendered only inside an expanded row; a collapsed
        // row never formats IPs or sub-rows.
        d.panel_ips.clear();
        d.panel_show_ips = row.expanded && row.endpoint.is_dns();
        let panel_resolve_hint = row.expanded && d.panel_show_ips && {
            // Persisted resolved addresses are the source of truth; the
            // display cache can lag on a cold start.
            let mut first = true;
            for ip in &row.resolved_ips {
                if !first {
                    d.panel_ips.push(' ');
                }
                first = false;
                let _ = write!(d.panel_ips, "[{ip}]");
            }
            if d.panel_ips.is_empty() {
                d.panel_ips.push_str("[?]");
                true
            } else {
                false
            }
        };

        let panel_rows: Vec<PanelRow> = if row.expanded {
            let active_id = row.active_link().map(|l| l.protocol_id);
            row.links
                .iter()
                .map(|link| {
                    let proto = row.protocols.get(&link.protocol_id);
                    let delay = match (
                        link.purge_reason,
                        link.latency.real_delay.or(link.latency.fast_delay),
                    ) {
                        (Some(reason), _) => format!("[{}]", purge_label(reason)),
                        (None, Some(delay)) => format!("{delay}ms"),
                        (None, None) => "-".to_string(),
                    };
                    let speed = link.speed_bps.map_or_else(
                        || "—".to_string(),
                        |s| {
                            let mut out = String::new();
                            write_speed_mibps(&mut out, s as u64);
                            out
                        },
                    );
                    let traffic = {
                        let total = link.traffic.total_down + link.traffic.total_up;
                        if total == 0 {
                            "-".to_string()
                        } else {
                            format_traffic(total as u64)
                        }
                    };
                    let (outbound, outbound_country) = link.latency.ip.clone().map_or_else(
                        || ("—".to_string(), "—".to_string()),
                        |ip| {
                            let country = state.outbound_country_for(&ip).map_or_else(
                                || "—".to_string(),
                                |iso| format!("{} {iso}", iso_to_flag(&iso)),
                            );
                            (ip, country)
                        },
                    );
                    let (t, s) = proto.map_or((None, None), |p| {
                        (
                            Some(p.transport.r#type.as_str()),
                            Some(p.security.r#type.as_str()),
                        )
                    });
                    let config_type = match (t, s) {
                        (None, None) => "-".to_string(),
                        (t, s) => {
                            let base = format!("{}/{}", t.unwrap_or("-"), s.unwrap_or("-"));
                            if proto.is_some_and(|p| {
                                leas_native::security::fingerprint::resolve_fingerprint(
                                    p.security.fp.as_deref(),
                                )
                                .1
                            }) {
                                format!("{base}~")
                            } else {
                                base
                            }
                        }
                    };
                    let protocol_type =
                        proto.map_or_else(|| "-".to_string(), |p| p.proto_kind.to_string());
                    PanelRow {
                        marker: if Some(link.protocol_id) == active_id {
                            "●".to_string()
                        } else {
                            "○".to_string()
                        },
                        proto_id_hex: format!("{:08x}", link.protocol_id.get() as u32),
                        last_seen: format_ts(link.last_seen_at),
                        last_used: link
                            .last_used_at
                            .map_or_else(|| "never".to_string(), format_relative_ts),
                        protocol_type,
                        config_type,
                        delay,
                        speed,
                        traffic,
                        outbound,
                        outbound_country,
                        stab: stability_ratio(link),
                        state: link_state_token(row, link).to_string(),
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        d.expand_prefix = if row.links.len() > 1 {
            if row.expanded { '▾' } else { '▸' }
        } else {
            ' '
        };
        d.expanded = row.expanded;
        d.row_style = base_style;
        // Whitelist highlights, split by owner (the dropped White column
        // carried both): the CIDR verdict belongs to the endpoint, so it
        // greens Address; the SNI verdict belongs to the representative
        // link's protocol config, so it greens Protocol and Config.
        d.address_style = if info.is_some_and(crate::types::EndpointInfo::cidr_hit) {
            ThemeStyles::success(theme)
        } else {
            ThemeStyles::footer_value(theme)
        };
        let sni_whitelisted = representative_sni_whitelisted(state, row, representative);
        let proto_style = if sni_whitelisted {
            ThemeStyles::success(theme)
        } else {
            ThemeStyles::footer_value(theme)
        };
        d.protocol_style = proto_style;
        d.config_style = proto_style;
        d.exit_style = ThemeStyles::footer_value(theme);
        // Inbound flag: accent-bold only for a proven multi-hop row — a
        // style distinct from the connected row's bg+underline and from
        // the whitelist greens above. Plain row style otherwise.
        let outbound_ip = active_outbound_ip
            .and_then(|ip| ip.parse().ok())
            .or(info_outbound_ip);
        d.inbound_flag_style = if resolved && inbound_flag_highlight(&row.resolved_ips, outbound_ip)
        {
            ThemeStyles::container_title(theme).add_modifier(Modifier::BOLD)
        } else {
            base_style
        };
        d.border_style = ThemeStyles::container_border(theme);
        d.prefix_style = ThemeStyles::container_title(theme).add_modifier(Modifier::BOLD);
        d.panel_selected_style = ThemeStyles::panel_row_selected(theme);
        d.panel_selected = if i == selected {
            state.selected_sub
        } else {
            None
        };
        d.panel_resolve_hint = panel_resolve_hint;
        d.panel_rows = panel_rows;
    }
    // Store the rebuild: fingerprint + rows. The dirty bits are cleared here
    // (a rebuild is the reset point; mutation sites re-set them on the next
    // change). The multi-select projection is sorted for cheap membership
    // comparison on the next frame.
    cache.gen_id = state.endpoints_gen;
    cache.selected_index = selected;
    cache.selected_sub = state.selected_sub;
    cache.connected_protocol_id = state.connected_protocol_id;
    cache.multi_select = state.multi_select.iter().copied().collect();
    cache.multi_select.sort_unstable();
    cache.expanded = rows.iter().map(|r| r.expanded).collect();
    cache.dirty = 0;
    std::rc::Rc::clone(&cache.rows)
}

/// The endpoint grid's columns (spec §7 + `2026-10-20-stab-alive-design` D5):
/// logical id, header label, width. One owner for the header row, the width
/// drops, and the row-cell match — a label or order change lands here once.
/// `Stab` sits directly after `Real`: the two cells describe the SAME
/// representative link, and the spec requires them adjacent.
///
/// The Fast column sits BEFORE `Real` (spec D17): the transport
/// measurement is the fact a row has BEFORE its verdict, so a reader sees
/// "the server answered in 12 ms, the real probe failed" left to right.
/// A decisive auth state prefixes the Real cell instead of a column.
const GRID_COLUMNS: [(usize, &str, u16); 12] = [
    (0, "", 2),         // status glyph + expand chevron in the gap cell
    (1, "Flag", 5),     // inbound flag
    (2, "Address", 24), // host (full width; the chevron moved to column 0)
    (3, "Port", 6),     // port
    (4, "Protocol", PROTOCOL_WIDTH as u16),
    (5, "Config", CONFIG_WIDTH as u16),
    (6, "Fast", 4),   // the transport span (spec D2); saturates at 9999
    (7, "Real", 8),   // real span/marker, decisive auth glyph prefixed
    (8, "Stab", 8),   // ring successes/attempts + streak suffix when Alive
    (9, "MiB/s", 6),  // representative link's peak download rate
    (10, "Out", 5),   // exit flag
    (11, "Exit", 14), // exit IP
];

/// One width solve for header and body: pane width minus the 2-cell frameless
/// inset and the 1-cell scrollbar, minus inter-column spacing. Drop order:
/// Exit, Out, Stab, Fast, Speed; then shrink Address toward a 12-cell floor.
fn grid_column_widths(width: u16) -> [u16; GRID_COLUMNS.len()] {
    let mut widths = [0u16; GRID_COLUMNS.len()];
    for (slot, (_, _, w)) in widths.iter_mut().zip(GRID_COLUMNS.iter()) {
        *slot = *w;
    }
    let budget = width.saturating_sub(3);
    let mut kept = [true; GRID_COLUMNS.len()];
    let drops = [11usize, 10, 8, 6, 9];
    let mut next_drop = 0;
    loop {
        let n = kept.iter().filter(|&&k| k).count();
        let total: u16 = widths
            .iter()
            .zip(kept.iter())
            .filter(|(_, k)| **k)
            .map(|(w, _)| *w)
            .sum::<u16>()
            + n.saturating_sub(1) as u16;
        if total <= budget {
            break;
        }
        let excess = total - budget;
        let shrink = excess.min(widths[2].saturating_sub(12));
        if shrink > 0 {
            widths[2] -= shrink;
            continue;
        }
        if next_drop >= drops.len() {
            break;
        }
        kept[drops[next_drop]] = false;
        next_drop += 1;
    }
    for (i, slot) in widths.iter_mut().enumerate() {
        if !kept[i] {
            *slot = 0;
        }
    }
    widths
}

/// The Profiles grid's header, cached per `(pane width, header role)`.
///
/// Width-aware drop (tui-polish D7, re-derived for the §7 grid): the inner
/// width decides which columns survive. `Real` is protected — a row without
/// its verdict is useless. Drop order: Exit, Out, Stab, Fast, Speed;
/// then Address shrinks toward a 12-cell floor. Surviving columns carry their
/// LOGICAL id through `order`, so a drop never shifts another column's
/// meaning.
///
/// The geometry is derived from the pane width alone, so the frame reuses it:
/// rebuilding per draw cost a widths `Vec`, an order `Vec` and one `Vec<Span>`
/// per header line (15 of them) on every single frame.
#[derive(Default)]
pub struct GridHeaderCache {
    width: u16,
    header_style: Style,
    filled: bool,
    columns: Vec<Column<'static>>,
    order: Vec<usize>,
}

impl GridHeaderCache {
    /// The header columns and their positional -> logical order for `width`.
    pub fn for_width(&mut self, width: u16, header_style: Style) -> (&[Column<'static>], &[usize]) {
        if !self.filled || self.width != width || self.header_style != header_style {
            self.rebuild(width, header_style);
        }
        (&self.columns, &self.order)
    }

    fn rebuild(&mut self, width: u16, header_style: Style) {
        let widths = grid_column_widths(width);
        self.columns.clear();
        self.order.clear();
        for (logical, (_, label, _)) in GRID_COLUMNS.iter().enumerate() {
            if widths[logical] == 0 {
                continue;
            }
            self.order.push(logical);
            let header = if label.is_empty() {
                Line::raw("")
            } else if logical == 4 {
                // The Protocol column is right-aligned: pad the header the
                // same way the row cell pads its kind.
                Line::from(Span::styled(
                    format!("{label:>PROTOCOL_WIDTH$}"),
                    header_style,
                ))
            } else {
                Line::from(Span::styled(*label, header_style))
            };
            self.columns
                .push(Column::new(header, ColumnWidth::Fixed(widths[logical])));
        }
        self.width = width;
        self.header_style = header_style;
        self.filled = true;
    }
}

fn render_group_band(
    frame: &mut Frame,
    inner: Rect,
    columns: &[Column],
    order: &[usize],
    theme: &opaline::Theme,
) {
    const GROUPS: [&str; 4] = ["Identity", "Route", "Latency & Health", "Exit"];
    let mut spans = [(u16::MAX, 0u16); 4];
    let mut x = inner.x;
    let right = inner.right().saturating_sub(1);
    for (i, column) in columns.iter().enumerate() {
        let logical = order.get(i).copied().unwrap_or(i);
        let width = match column.width {
            ColumnWidth::Fixed(w) => w,
            _ => 0,
        };
        let group = match logical {
            0..=3 => 0,
            4..=5 => 1,
            6..=9 => 2,
            _ => 3,
        };
        if width > 0 && x < right {
            spans[group].0 = spans[group].0.min(x);
            spans[group].1 = spans[group].1.max(x.saturating_add(width));
        }
        x = x.saturating_add(width).saturating_add(1);
    }
    let style = ThemeStyles::container_title(theme);
    for (group, (start, end)) in spans.into_iter().enumerate() {
        if start == u16::MAX || end <= start {
            continue;
        }
        let width = end.min(right).saturating_sub(start) as usize;
        if width >= GROUPS[group].len() {
            frame
                .buffer_mut()
                .set_stringn(start, inner.y, GROUPS[group], width, style);
        }
    }
}

fn render_data_grid(
    frame: &mut Frame,
    area: Rect,
    display_rows: &[DisplayRowData],
    selected_display_idx: usize,
    state: &AppState,
    theme: &opaline::Theme,
) {
    // Pane 1 supplies the frame (spec §6): the table renders frameless, inset
    // one cell per side to preserve the geometry the old Block's border gave.

    let header_style = ThemeStyles::table_header(theme);
    // Column geometry is a function of the pane width and the header role
    // alone. Recomputing it per frame allocated a `Vec` of widths, a `Vec` of
    // logical ids and one `Vec<Span>` per header line, every draw; the cache
    // rebuilds only when one of those two inputs changes.
    let mut header_cache = state.grid_header_cache.borrow_mut();
    let (columns, order) = header_cache.for_width(area.width, header_style);

    let inner = Rect {
        x: area.x + 1,
        y: area.y + 1,
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(2),
    };
    let show_groups = inner.height >= 6 && inner.width >= 80;
    if show_groups {
        render_group_band(frame, inner, columns, order, theme);
    }
    let table_inner = if show_groups {
        Rect {
            y: inner.y.saturating_add(1),
            height: inner.height.saturating_sub(1),
            ..inner
        }
    } else {
        inner
    };

    // Scroll offset: keep the selected row roughly centered, in line units —
    // expanded rows are taller than 1, so row-index math would strand the
    // last rows below the viewport. Heights are read straight off the rows
    // (each is an O(1) match), so they never need a per-frame `Vec`.
    let data_offset = compute_scroll_offset(
        display_rows.len(),
        |index| display_rows[index].height(table_inner.width),
        selected_display_idx,
        table_inner.height,
    );
    let scrollbar_total = usize::try_from(state.page_total).unwrap_or(usize::MAX);
    let scrollbar_offset = state.page_offset.saturating_add(data_offset);
    let multi_selected: std::collections::HashSet<usize> = display_rows
        .iter()
        .enumerate()
        .filter(|(_, row)| state.multi_select.contains(&row.endpoint_id))
        .map(|(index, _)| index)
        .collect();

    // No sort indicator: the page order is fixed by the ordering law, and the
    // header carries no arrow at all.
    let data_table = DataTable::new(columns, display_rows)
        .highlight_style(ThemeStyles::table_row_selected(theme))
        .selection_style(ThemeStyles::table_row_selected(theme))
        .column_spacing(1)
        .column_order(order)
        .total_rows(Some(scrollbar_total))
        .scrollbar_offset(Some(scrollbar_offset))
        .scrollbar(
            ThemeStyles::scrollbar_thumb(theme),
            ThemeStyles::scrollbar_track(theme),
        );

    let mut table_state = DataTableState {
        offset: data_offset,
        selected: Some(selected_display_idx),
        multi_selected,
    };

    frame.render_stateful_widget(data_table, table_inner, &mut table_state);
}

/// First visible sub-row of a windowed panel: keeps the selected sub-row near
/// the middle of the `max_visible`-row window, clamped so the window always
/// shows `max_visible` rows when the list is that long.
fn panel_window(total: usize, selected: Option<usize>, max_visible: usize) -> usize {
    if total <= max_visible || max_visible == 0 {
        return 0;
    }
    let sel = selected.unwrap_or(0).min(total - 1);
    sel.saturating_sub(max_visible / 2).min(total - max_visible)
}

/// First visible row index that keeps the selected row roughly centered.
/// `height_at(i)` is row i's height (expanded rows are taller than 1). The
/// return value is a row index because [`DataTableState::offset`] indexes
/// `DataTable::rows`, even though vertical positioning uses line heights.
///
/// Heights come from a closure, not a slice, so a frame never has to collect
/// them into a `Vec`: every caller can read them off the row (`height` is an
/// O(1) match on `expanded`).
fn compute_scroll_offset(
    row_count: usize,
    height_at: impl Fn(usize) -> u16,
    selected: usize,
    viewport_height: u16,
) -> usize {
    let inner_height = viewport_height.saturating_sub(3) as usize;
    if selected >= row_count {
        return 0;
    }
    let selected_height = height_at(selected);
    if selected_height as usize >= inner_height {
        return selected.min(row_count.saturating_sub(1));
    }

    let mut selected_start = 0usize;
    for index in 0..selected {
        selected_start += height_at(index) as usize;
    }
    let ideal_line =
        selected_start.saturating_sub(inner_height.saturating_sub(selected_height as usize) / 2);

    // Earliest row that still shows the selected row's last line. For a
    // selected row taller than the viewport, this is the selected row itself.
    let minimum_line = selected_start
        .saturating_add(selected_height as usize)
        .saturating_sub(inner_height);
    let mut line = 0usize;
    let mut minimum_offset = selected;
    for index in 0..row_count {
        if line >= minimum_line {
            minimum_offset = index;
            break;
        }
        line += height_at(index) as usize;
    }

    // Latest row offset that still fills the viewport from the end. A row
    // taller than the viewport remains partially visible at the last index.
    let mut rows_from_end = 0usize;
    let mut height_from_end = 0usize;
    for index in (0..row_count).rev() {
        let height = height_at(index) as usize;
        if height_from_end + height > inner_height {
            break;
        }
        height_from_end += height;
        rows_from_end += 1;
    }
    let maximum_offset = row_count
        .saturating_sub(rows_from_end)
        .min(row_count.saturating_sub(1));
    let minimum_offset = minimum_offset.min(maximum_offset);

    // Convert the ideal LINE position to the closest actual ROW start.
    let mut best = minimum_offset;
    let mut best_distance = usize::MAX;
    line = 0;
    for index in 0..=maximum_offset {
        if index >= minimum_offset {
            let distance = line.abs_diff(ideal_line);
            if distance < best_distance {
                best = index;
                best_distance = distance;
            }
        }
        line += height_at(index) as usize;
    }
    best
}

fn format_traffic(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:>4.1}GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:>4.1}MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:>4.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes:>4}B ")
    }
}

/// Append `s` padded to `width` cells (truncate at a char boundary first).
fn push_padded(out: &mut String, s: &str, width: usize) {
    let w = unicode_width::UnicodeWidthStr::width(s);
    if w > width {
        let mut char_w = 0usize;
        let mut end = 0usize;
        for (i, c) in s.char_indices() {
            let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(1);
            if char_w + cw > width.saturating_sub(1) {
                break;
            }
            char_w += cw;
            end = i + c.len_utf8();
        }
        out.push_str(&s[..end]);
        for _ in char_w..width {
            out.push(' ');
        }
    } else {
        out.push_str(s);
        for _ in w..width {
            out.push(' ');
        }
    }
}

/// Append `s` centred in `width` cells (extra space on the LEFT for odd widths).
fn push_centered(out: &mut String, s: &str, width: usize) {
    let w = unicode_width::UnicodeWidthStr::width(s);
    if w >= width {
        push_padded(out, s, width);
        return;
    }
    let left = (width - w).div_ceil(2);
    let right = width - w - left;
    for _ in 0..left {
        out.push(' ');
    }
    out.push_str(s);
    for _ in 0..right {
        out.push(' ');
    }
}

/// Append `s` right-aligned in `width` cells.
fn push_right_aligned(out: &mut String, s: &str, width: usize) {
    let w = unicode_width::UnicodeWidthStr::width(s);
    if w >= width {
        push_padded(out, s, width);
        return;
    }
    for _ in 0..width - w {
        out.push(' ');
    }
    out.push_str(s);
}

/// Truncate `out` in place to `width` cells and pad it (the `truncate_pad`
/// shape, without the fresh `String`).
fn truncate_in_place(out: &mut String, width: usize) {
    if unicode_width::UnicodeWidthStr::width(out.as_str()) > width {
        let mut char_w = 0usize;
        let mut end = 0usize;
        for (i, c) in out.char_indices() {
            let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(1);
            if char_w + cw > width.saturating_sub(1) {
                break;
            }
            char_w += cw;
            end = i + c.len_utf8();
        }
        out.truncate(end);
    }
    let w = unicode_width::UnicodeWidthStr::width(out.as_str());
    for _ in w..width {
        out.push(' ');
    }
}
/// `truncate_pad` into a buffer.
fn write_truncate_pad(out: &mut String, s: &str, width: usize) {
    out.clear();
    push_padded(out, s, width);
}

/// Write a bracketed 4-cell status marker: `[name]`, `[n-a]`, `[real]`.
fn write_marker(out: &mut String, label: &str) {
    out.clear();
    out.push('[');
    push_centered(out, label, 4);
    out.push(']');
}

/// The row the footer describes: the FILTERED row at `selected_index`.
/// With a search filter active, `selected_index` indexes the filtered list,
/// not `state.endpoints` — resolving through `filtered_profiles()` keeps the
/// footer in sync with the highlighted row (and the none-selected branch).
pub(crate) fn footer_row(state: &AppState) -> Option<&EndpointRow> {
    state.filtered_profiles().nth(state.selected_index)
}

fn render_footer(frame: &mut Frame, area: Rect, state: &AppState, theme: &opaline::Theme) {
    if area.height < 1 {
        return;
    }

    let label = ThemeStyles::footer_label(theme);
    let value = ThemeStyles::footer_value(theme);
    // Two stack buffers, both alive for the whole line: the footer is rebuilt
    // every frame, so its `format!`/`to_string` pairs were per-frame churn.
    let mut address_buf = FmtBuf::<160>::default();
    let mut rows_buf = FmtBuf::<96>::default();
    let mut hint_buf = FmtBuf::<64>::default();
    let mut spans: Vec<Span> = Vec::with_capacity(6);
    match footer_row(state) {
        None => spans.push(Span::styled(" Server: (none selected)", label)),
        Some(row) => {
            let host = row.endpoint.display_host(&row.resolved_ips);
            let addr = if host.is_empty() { "-" } else { host.as_str() };
            spans.push(Span::styled(" Server: ", label));
            spans.push(Span::styled(
                address_buf.put(format_args!("{addr}:{}  ", row.endpoint.port)),
                value,
            ));
        }
    }
    // Page position: a 200-row window must not look like a 200-entry feed.
    if state.profiles_total() > 0 {
        let first = state.page_offset as u64 + 1;
        let last = state.page_offset as u64 + state.endpoints.len() as u64;
        spans.push(Span::styled(" ", label));
        spans.push(Span::styled(
            rows_buf.put(format_args!(
                "rows {first}-{last} of {}",
                state.profiles_total()
            )),
            label,
        ));
    }
    // Heartbeat candidate count for the selected policy: a cached number
    // (refreshed off the render path), formatted into the footer's own buffer
    // so the frame allocates nothing.
    if state.config.heartbeat.enabled
        && let Some(hint) = state
            .heartbeat
            .hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .copied()
    {
        spans.push(Span::styled(" ", label));
        spans.push(Span::styled(
            hint_buf.put(format_args!("{}: {}", hint.label(), hint.count)),
            value,
        ));
    }
    let line = Line::from(spans).patch_style(ThemeStyles::status_footer(theme));
    let footer = Paragraph::new(line).style(ThemeStyles::status_footer(theme));
    frame.render_widget(footer, area);
}

fn render_filter_strip(frame: &mut Frame, area: Rect, state: &AppState, theme: &opaline::Theme) {
    let view_label = match state.purgatory_view {
        leas_db::models::LinkDomain::Active => "Active",
        leas_db::models::LinkDomain::Purgatory => "Purgatory",
        leas_db::models::LinkDomain::All => "All",
    };
    let title = ThemeStyles::container_title(theme);
    let warning = ThemeStyles::warning(theme);
    // Borrowed pieces into ONE span vec: the strip is rebuilt every frame, and
    // the old shape allocated two `String`s plus a wrapper `Vec` for them.
    let mut spans = Vec::with_capacity(10);
    spans.push(Span::styled(" View: ", title));
    spans.push(Span::styled(view_label, title));
    spans.push(Span::styled(" [P]", title));
    let mask = leas_linkstate::StateMask::from_bits_truncate(*crate::ui::filter::page_bits(state));
    let mask_bits = mask.bits().count_ones();
    let mut mask_buf = FmtBuf::<24>::default();
    spans.push(Span::styled(
        mask_buf.put(format_args!("  States {mask_bits}/7 [f]")),
        title,
    ));
    if !state.multi_select.is_empty() {
        spans.push(Span::styled(
            format!("  {} selected", state.multi_select.len()),
            title,
        ));
    }
    spans.push(Span::raw("  "));
    if state.search_focused {
        spans.push(Span::styled("/ ", warning));
        spans.push(Span::styled(state.search_query.as_str(), warning));
        spans.push(Span::styled("▉", warning));
    } else if state.search_query.is_empty() {
        spans.push(Span::styled(" /  (press / to search)", warning));
    } else {
        spans.push(Span::styled("/ ", warning));
        spans.push(Span::styled(state.search_query.as_str(), warning));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

#[cfg(test)]
mod page_window_tests {
    use std::sync::Arc;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn scrollbar_thumb_row(state: &AppState, rows: &[DisplayRowData]) -> usize {
        let area = Rect::new(0, 0, 125, 10);
        let mut terminal = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
        terminal
            .draw(|frame| {
                render_data_grid(
                    frame,
                    area,
                    rows,
                    state.selected_index,
                    state,
                    state.theme(),
                );
            })
            .unwrap();
        let symbols: String = (1..area.height)
            .map(|y| terminal.backend().buffer()[(area.width - 2, y)].symbol())
            .collect();
        symbols
            .char_indices()
            .find(|(_, symbol)| matches!(*symbol, '█' | '▄' | '▀'))
            .map_or_else(
                || panic!("scrollbar glyphs: {symbols:?}"),
                |(index, _)| index,
            )
    }

    #[tokio::test]
    async fn rendered_scrollbar_moves_across_full_feed() {
        let mut state = two_page_state().await;
        let first_page = display(&state);
        let first_thumb = scrollbar_thumb_row(&state, &first_page);

        state.selected_index = PROFILES_PAGE_SIZE - 1;
        move_selection(&mut state, 1).await;
        let second_page = display(&state);
        let second_thumb = scrollbar_thumb_row(&state, &second_page);

        assert!(
            second_thumb > first_thumb,
            "page 2 thumb ({second_thumb}) must follow page 1 ({first_thumb})"
        );
    }
    use super::*;
    use crate::ops::profiles::{PROFILES_PAGE_SIZE, move_selection, reload_profiles, test_support};

    /// Two FULL pages of endpoints, loaded through the real query path — a
    /// short second page would let the display cache miss on row count alone
    /// and mask a stale page.
    async fn two_page_state() -> AppState {
        let db = Arc::new(leas_db::Database::in_memory().await.unwrap());
        let count = PROFILES_PAGE_SIZE * 2;
        for i in 1..=count as i64 {
            let row = test_support::fake_row(i, &format!("h{i:05}.example"), 1);
            db.upsert_endpoint(&row.endpoint).await.unwrap();
            for link in &row.links {
                db.upsert_link(link).await.unwrap();
                if let Some(proto) = row.protocols.get(&link.protocol_id) {
                    db.upsert_protocol(proto).await.unwrap();
                }
            }
        }
        let mut state = test_support::test_state(Vec::new()).await;
        state.db = db;
        state.purgatory_view = leas_db::models::LinkDomain::All;
        reload_profiles(&mut state).await;
        state
    }

    /// The whole chain: a link's RING reaches the panel cell. `stability_ratio`
    /// is correct in isolation (the test above) and the panel draws whatever
    /// `PanelRow.stab` holds (the render test) — this pins the one line between
    /// them, reading a real `ProfileStats` through `build_display_rows`.
    #[tokio::test]
    async fn a_links_ring_reaches_the_panel_cell() {
        let mut row = crate::ops::profiles::test_support::fake_row(1, "10.0.0.1", 2);
        // Link 0: 12 successes out of 16. Link 1: never sampled.
        row.links[0].stab_mask = (1 << 12) - 1;
        row.links[0].stab_len = 16;
        // Only an EXPANDED row builds its panel.
        row.expanded = true;
        let mut state = crate::ops::profiles::test_support::test_state(vec![row]).await;
        state.endpoints[0].expanded = true;
        let rows = display(&state);
        let panel = &rows[0].panel_rows;
        assert_eq!(panel.len(), 2, "both links render a sub-row");
        assert_eq!(panel[0].stab, "12/16", "the ring, as a ratio");
        assert_eq!(panel[1].stab, "—", "an unsampled link says so, not 0/0");
    }

    /// The dropped White column's two verdicts now green their owner columns:
    /// CIDR (endpoint) greens Address only — never Exit; the representative
    /// link's SNI verdict greens Protocol+Config. A known different exit IP
    /// marks the inbound flag accent-bold (not the connected style); a
    /// same-IP exit leaves it in the plain row style.
    #[tokio::test]
    async fn whitelist_greens_owner_columns_and_multihop_marks_the_flag() {
        use crate::types::EndpointInfo;
        use crate::ui::theme::ThemeStyles;
        use ratatui::style::Modifier;
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, content: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            path
        };
        let checker = std::sync::Arc::new(
            leas_host_features::HostFeaturesChecker::new(
                &write("sni.txt", "host.example.com\n"),
                &write("ip.txt", ""),
                &write("cidr.txt", ""),
            )
            .unwrap(),
        );

        // Production page shape: the projection unloads the protocol config
        // (`Deferred::default()`) and carries only the display columns — so
        // the verdict must come from `security.sni`/endpoint fallback, never
        // from a loaded config the page never produces.
        let page_row = |state: &mut AppState| {
            for proto in state.endpoints[0].protocols.values_mut() {
                proto.config = toasty::Deferred::default();
                proto.security.r#type = leas_proto::proto_spec::SecurityType::Reality;
                proto.security.sni = None;
            }
        };
        let mut state = crate::ops::profiles::test_support::test_state(vec![
            crate::ops::profiles::test_support::fake_row(1, "host.example.com", 1),
        ])
        .await;
        page_row(&mut state);
        state.host_features = Some(std::sync::Arc::clone(&checker));
        state.endpoint_info.insert(
            1,
            EndpointInfo {
                country: Some("NL".into()),
                host_features: leas_host_features::HostFeatures {
                    sni_whitelisted: false,
                    ip_whitelisted: false,
                    cidr_whitelisted: true,
                },
                outbound_ip: Some("8.8.8.8".parse().unwrap()),
                ..EndpointInfo::default()
            },
        );
        let theme = state.theme().clone();
        let rows = display(&state);
        let row = &rows[0];
        assert_eq!(
            row.address_style,
            ThemeStyles::success(&theme),
            "CIDR-whitelisted inbound greens Address"
        );
        assert_eq!(
            row.protocol_style,
            ThemeStyles::success(&theme),
            "SNI-whitelisted representative greens Protocol"
        );
        assert_eq!(row.config_style, ThemeStyles::success(&theme));
        assert_eq!(
            row.exit_style,
            ThemeStyles::footer_value(&theme),
            "the inbound CIDR verdict must not green the exit IP"
        );
        assert_eq!(
            row.inbound_flag_style,
            ThemeStyles::container_title(&theme).add_modifier(Modifier::BOLD),
            "different exit IP marks the inbound flag"
        );
        assert_ne!(
            row.inbound_flag_style,
            ThemeStyles::table_row_connected(&theme),
            "multi-hop mark is distinct from the connected-row style"
        );

        // Same-IP exit, no CIDR: plain address and plain flag.
        let mut plain = crate::ops::profiles::test_support::test_state(vec![
            crate::ops::profiles::test_support::fake_row(1, "host.example.com", 1),
        ])
        .await;
        page_row(&mut plain);
        plain.host_features = Some(checker);
        plain.endpoint_info.insert(
            1,
            EndpointInfo {
                country: Some("NL".into()),
                outbound_ip: Some("10.0.0.1".parse().unwrap()),
                ..EndpointInfo::default()
            },
        );
        let plain_theme = plain.theme().clone();
        let rows = display(&plain);
        assert_eq!(
            rows[0].address_style,
            ThemeStyles::footer_value(&plain_theme),
            "no CIDR verdict, no green Address"
        );
        assert_eq!(
            rows[0].inbound_flag_style,
            ThemeStyles::table_row_selected(&plain_theme),
            "same-IP exit keeps the plain (selected-row) flag style"
        );
    }

    fn display(state: &AppState) -> Vec<DisplayRowData> {
        let rows: Vec<&EndpointRow> = state.endpoints.iter().collect();
        let theme = state.theme();
        (*build_display_rows(&rows, state.selected_index, state, theme)).clone()
    }

    /// The reuse path must produce exactly what a fresh build produces: every
    /// cell is rewritten into its resident buffer, so a stale field would show
    /// up here instead of on screen. The buffer identity is asserted too — a
    /// future edit that drops reuse would still pass value equality.
    #[tokio::test]
    async fn reused_rows_equal_a_fresh_build() {
        let mut state = two_page_state().await;
        let theme = state.theme().clone();
        // Exercise the conditional half: two expanded rows with panel content.
        for row in state.endpoints.iter_mut().take(2) {
            row.expanded = true;
        }
        let first = {
            let rows: Vec<&EndpointRow> = state.endpoints.iter().collect();
            (*build_display_rows(&rows, state.selected_index, &state, &theme)).clone()
        };
        assert!(
            first[0].panel_resolve_hint || !first[0].panel_rows.is_empty(),
            "the fixture must build panel content"
        );
        let buffer = {
            let cache = state.display_rows_cache.borrow();
            (
                std::rc::Rc::as_ptr(&cache.rows),
                cache.rows[0].address_str.as_ptr(),
                cache.rows[0].test_str.capacity(),
            )
        };

        state.mark_rows_dirty(ROWS_DIRTY_TEST);
        let reused = {
            let rows: Vec<&EndpointRow> = state.endpoints.iter().collect();
            (*build_display_rows(&rows, state.selected_index, &state, &theme)).clone()
        };
        assert_eq!(first, reused, "a dirty rebuild must be idempotent");
        assert_eq!(
            {
                let cache = state.display_rows_cache.borrow();
                (
                    std::rc::Rc::as_ptr(&cache.rows),
                    cache.rows[0].address_str.as_ptr(),
                    cache.rows[0].test_str.capacity(),
                )
            },
            buffer,
            "the dirty rebuild must reuse the resident rows and cells"
        );

        // Collapse: the panel fields must be dropped from the resident row.
        for row in state.endpoints.iter_mut().take(2) {
            row.expanded = false;
        }
        state.mark_rows_dirty(ROWS_DIRTY_COUNTRY);
        let collapsed = {
            let rows: Vec<&EndpointRow> = state.endpoints.iter().collect();
            (*build_display_rows(&rows, state.selected_index, &state, &theme)).clone()
        };
        assert!(
            collapsed[0].panel_rows.is_empty(),
            "a collapse drops the sub-rows"
        );
        assert!(!collapsed[0].panel_resolve_hint);

        {
            let mut cache = state.display_rows_cache.borrow_mut();
            cache.rows = std::rc::Rc::new(Vec::new());
            cache.gen_id = u64::MAX;
        }
        let fresh = {
            let rows: Vec<&EndpointRow> = state.endpoints.iter().collect();
            (*build_display_rows(&rows, state.selected_index, &state, &theme)).clone()
        };
        assert_eq!(
            collapsed, fresh,
            "reused buffers must equal a build into a clean cache"
        );
    }

    /// Paging back onto a page whose rows are all already enriched (so the
    /// enrichment seeding marks nothing dirty) must still render that page.
    #[tokio::test]
    async fn returning_to_an_enriched_page_renders_it() {
        let mut state = two_page_state().await;
        let first_address = display(&state)[0].address_str.trim().to_string();

        state.selected_index = PROFILES_PAGE_SIZE - 1;
        move_selection(&mut state, 1).await; // page 2
        let second_address = display(&state)[0].address_str.trim().to_string();
        assert_ne!(first_address, second_address);

        state.selected_index = 0;
        move_selection(&mut state, -1).await; // back to page 1
        assert_ne!(first_address, second_address);
        assert_eq!(state.page_offset, 0);
        assert_eq!(
            display(&state)[0].address_str.trim(),
            first_address,
            "page 1 must render again"
        );
    }

    /// A page change must show the new page's rows: the display cache key has
    /// to see the page, not just the loaded row count.
    #[tokio::test]
    async fn page_change_refreshes_the_display_rows() {
        let mut state = two_page_state().await;
        let before = display(&state);
        let before_addr = before[0].address_str.clone();

        state.selected_index = PROFILES_PAGE_SIZE - 1;
        move_selection(&mut state, 1).await;

        let after = display(&state);
        assert_ne!(
            after[0].address_str, before_addr,
            "page 2's first row must not be page 1's cached row"
        );
        assert_eq!(
            after[0].address_str.trim(),
            state.endpoints[0]
                .endpoint
                .display_host(&state.endpoints[0].resolved_ips),
            "the Address column carries the host only; port is its own column"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use rstest::rstest;

    fn rendered_text(state: &AppState, area: Rect) -> String {
        let mut terminal =
            Terminal::new(ratatui::backend::TestBackend::new(area.width, area.height)).unwrap();
        terminal.draw(|frame| render(frame, area, state)).unwrap();
        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[tokio::test]
    async fn filtered_empty_state_names_the_search_query() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.search_query = "nope".to_string();
        let area = Rect::new(0, 0, 100, 8);
        let text = rendered_text(&state, area);
        assert!(
            text.contains("No match for \"nope\""),
            "filtered-empty search must name the query, got:\n{text}"
        );

        state.search_query.clear();
        let text = rendered_text(&state, area);
        assert!(
            text.contains("No profiles — press 'a' to add one"),
            "an empty store keeps the add guidance, got:\n{text}"
        );
    }

    /// The panel's stability cell (spec §8): a ratio when the link has samples,
    /// and the neutral marker — never a fake `0/0` — when it has none.
    #[test]
    fn the_stability_cell_shows_the_ratio_or_a_dash() {
        let mut link = crate::ops::profiles::test_support::fake_row(1, "10.0.0.1", 1)
            .links
            .remove(0);
        assert_eq!(stability_ratio(&link), "—", "no samples is not 0/0");

        link.stab_mask = 0b1011;
        link.stab_len = 4;
        assert_eq!(stability_ratio(&link), "3/4");

        link.stab_mask = (1 << 16) - 1;
        link.stab_len = 16;
        assert_eq!(stability_ratio(&link), "16/16");

        // A corrupt stored len is clamped, not panicked on.
        link.stab_len = 999;
        assert_eq!(stability_ratio(&link), "16/16");
    }

    /// The merged row's three cells: the transport span, the auth glyph and
    /// the real verdict, side by side (spec D17).
    ///
    /// The decisive case is a row whose transport answered but whose config
    /// did not: the Fast cell keeps its number and the Real cell shows the
    /// failure marker. Today's single Test column cannot show that pair — it
    /// shows the marker alone, and the transport measurement is invisible.
    #[test]
    fn a_row_with_a_transport_span_and_a_real_failure_shows_both() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, Latency, ProfileErr};
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 1);
        row.links[0].latency = Latency {
            real_delay: None,
            fast_delay: Some(12),
            ip: None,
            auth: None,
        };
        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });

        let (fast, _) = compute_fast_cell(&row, true, &theme);
        let (real, _) = compute_test_cell(&row, true, &theme);
        assert!(fast.contains("12"), "the transport span shows: {fast:?}");
        assert_eq!(real, "[real]", "the real verdict shows the marker");
    }

    /// A `[fast]` marker SUPPRESSES the Fast column's number.
    ///
    /// The Fast column IS the transport measurement, and the marker says "the
    /// transport did not come up". A number beside that marker reads as the
    /// opposite — the row tells two stories at once, which is the
    /// inconsistency the 2026-10-22 report showed (a 74 ms transport span
    /// beside a `[fast]` marker, on a row whose last successful probe measured
    /// the transport at 2,975 ms).
    ///
    /// The stored measurement is not wrong — it is HISTORY (an earlier
    /// attempt's span). The newest verdict wins the cell, exactly as the Real
    /// cell's marker outranks a stale delay.
    #[test]
    fn a_transport_failure_marker_suppresses_the_fast_number() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, Latency, ProfileErr};
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 1);
        row.links[0].latency = Latency {
            real_delay: Some(2975),
            fast_delay: Some(74),
            ip: None,
            auth: None,
        };
        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Fast,
            text: "timeout on probe transport (limit 5s)".into(),
            stage: None,
            cause: None,
        });

        let (fast, _) = compute_fast_cell(&row, true, &theme);
        let (real, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(
            fast.trim(),
            "",
            "the transport measurement is contradicted by the marker: {fast:?}"
        );
        assert_eq!(real, "[fast]", "and the marker stands: {real:?}");
    }

    /// Decisive auth states prefix the Real cell (the folded Auth column):
    /// `Failed` always, `Unknown` only on an otherwise blank cell. `Ok`
    /// beside a delay,
    /// `·`, and never-observed render no glyph — the delay implies the ack,
    /// and blank must never claim a probe ran.
    #[test]
    fn decisive_auth_states_prefix_the_real_cell() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{AuthState, ErrorInfo, Latency, ProfileErr};
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 1);

        for (state, expect) in [
            (AuthState::Ok, "30"),
            (AuthState::Failed, "✗ 30"),
            (AuthState::NotApplicable, "30"),
            (AuthState::Unknown, "30"),
        ] {
            row.links[0].latency = Latency {
                real_delay: Some(30),
                fast_delay: Some(12),
                ip: None,
                auth: state.as_i64(),
            };
            let (text, _) = compute_test_cell(&row, true, &theme);
            assert_eq!(text.trim(), expect, "the {state:?} state beside a delay");
        }

        // Unknown with no delay: the ack never arrived and nothing else did.
        row.links[0].latency = Latency {
            auth: AuthState::Unknown.as_i64(),
            ..Latency::default()
        };
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(text.trim(), "?", "unknown without a delay prefixes");

        // Unknown beside a marker: the fresh verdict outranks stale auth.
        row.links[0].latency = Latency {
            auth: AuthState::Unknown.as_i64(),
            ..Latency::default()
        };
        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(text.trim(), "[real]", "unknown never prefixes a marker");
        row.links[0].error = None;

        // Never observed: no glyph, NOT `?`. "Never probed" and "probed, but
        // the ack did not arrive in time" are different facts.
        row.links[0].latency = Latency::real(30);
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(text.trim(), "30", "never observed renders no prefix");
    }

    /// A row with no transport measurement renders blanks in the Fast cell.
    #[test]
    fn an_unprobed_row_renders_blanks_in_the_fast_cell() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::Latency;
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 1);
        row.links[0].latency = Latency::default();
        let (fast, _) = compute_fast_cell(&row, true, &theme);
        assert_eq!(fast.trim(), "", "an unprobed row has no transport number");

        // A real delay alone does NOT fill the Fast cell: the two measurements
        // are independent facts (spec D2), and putting the real span in the
        // Fast column would make the two columns say the same thing.
        row.links[0].latency = Latency::real(42);
        let (fast, _) = compute_fast_cell(&row, true, &theme);
        assert_eq!(fast.trim(), "", "the real span is not a transport span");
    }

    /// The grid's header order (spec `2026-10-20-stab-alive-design` D5, plus
    /// the merged pipeline's D17): `Stab` sits directly AFTER `Real` — the
    /// two cells describe the same representative link, and the adjacency is
    /// the product requirement. The merged pipeline's two new columns sit
    /// BEFORE `Real`: the transport measurement is the fact a row has
    /// before its verdict.
    #[test]
    fn the_grid_puts_stab_right_after_real() {
        let labels: Vec<&str> = GRID_COLUMNS.iter().map(|&(_, label, _)| label).collect();
        assert_eq!(
            labels,
            [
                "", "Flag", "Address", "Port", "Protocol", "Config", "Fast", "Real", "Stab",
                "MiB/s", "Out", "Exit"
            ],
        );
        let real_pos = GRID_COLUMNS.iter().position(|&(_, l, _)| l == "Real");
        let stab_pos = GRID_COLUMNS.iter().position(|&(_, l, _)| l == "Stab");
        assert_eq!(stab_pos, real_pos.map(|p| p + 1), "adjacency, numerically");
        // The Fast column precedes Real: transport fact before verdict.
        let fast_pos = GRID_COLUMNS.iter().position(|&(_, l, _)| l == "Fast");
        assert!(fast_pos < real_pos, "Fast │ Real");
    }

    /// The row's Stab cell (spec `2026-10-20-stab-alive-design` D5) describes
    /// the REPRESENTATIVE link's ring — the same link the Test cell shows —
    /// and colors by success rate: ≥80% ok, ≥50% warn, below bad, no samples
    /// muted.
    #[test]
    fn stab_cell_follows_the_representative_link_and_colors_the_ratio() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::Latency;
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 2);

        // Representative: link 1 (the only measured one).
        row.links[0].latency = Latency::default();
        row.links[1].latency = Latency::real_with_ip(40, None);

        // No samples → muted dash, not 0/0.
        row.links[1].stab_mask = 0;
        row.links[1].stab_len = 0;
        let (text, style) = compute_stab_cell(&row, true, &theme);
        assert_eq!(text, "—", "no samples is the neutral marker");
        assert_eq!(style, ThemeStyles::hint(&theme), "no samples is muted");

        // 14/16 = 87.5% → ok; 12/16 = 75% → warn; 6/16 = 37.5% → bad.
        let mut cells = |mask: i64, len: i64| {
            row.links[1].stab_mask = mask;
            row.links[1].stab_len = len;
            compute_stab_cell(&row, true, &theme)
        };
        let (text, style) = cells((1 << 14) - 1, 16);
        assert_eq!(text, "14/16");
        assert_eq!(style, ThemeStyles::test_delay_ok(&theme));
        let (_, style) = cells((1 << 12) - 1, 16);
        assert_eq!(style, ThemeStyles::test_delay_warn(&theme));
        let (_, style) = cells((1 << 6) - 1, 16);
        assert_eq!(style, ThemeStyles::test_delay_bad(&theme));
    }

    #[test]
    fn speed_cell_renders_mibps_from_the_representative_link() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::Latency;
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 2);
        row.links[0].latency = Latency::default();
        row.links[1].latency = Latency::real_with_ip(40, None);

        // No measurement yet: blank, not a zero (a zero would read as
        // measured-and-slow).
        row.links[1].speed_bps = None;
        let (text, _) = compute_speed_cell(&row, true, &theme);
        assert_eq!(text, "", "unmeasured is blank");

        // 10 MiB/s: 10 * 8 * 1_048_576 bits per second.
        row.links[1].speed_bps = Some(10 * 8 * 1_048_576);
        let (text, style) = compute_speed_cell(&row, true, &theme);
        assert_eq!(text, "10.0", "the cell renders MiB/s with one decimal");
        assert_eq!(style, ThemeStyles::hint(&theme), "the number is neutral");

        // The representative link is the one measured: a sibling's stale
        // number must not render on the row.
        row.links[0].speed_bps = Some(8 * 8 * 1_048_576);
        let (text, _) = compute_speed_cell(&row, true, &theme);
        assert_eq!(text, "10.0", "the cell reads the representative link only");
    }

    fn sample_panel_row(marker: &str) -> PanelRow {
        PanelRow {
            marker: marker.to_string(),
            proto_id_hex: String::new(),
            stab: String::new(),
            state: String::new(),
            last_seen: String::new(),
            last_used: String::new(),
            protocol_type: String::new(),
            config_type: String::new(),
            delay: String::new(),
            speed: String::new(),
            traffic: String::new(),
            outbound: String::new(),
            outbound_country: String::new(),
        }
    }

    fn sample_row(expanded: bool, panel_rows: Vec<PanelRow>) -> DisplayRowData {
        DisplayRowData {
            endpoint_id: 0,
            indicator: String::new(),
            indicator_fg: Style::default(),
            inbound_flag: String::new(),
            address_str: String::new(),
            port_str: String::new(),
            protocol_str: String::new(),
            config_str: String::new(),
            test_str: String::new(),
            test_style: Style::default(),
            fast_str: String::new(),
            fast_style: Style::default(),
            stab_str: String::new(),
            stab_style: Style::default(),
            speed_str: String::new(),
            speed_style: Style::default(),
            outbound_addr: String::new(),
            outbound_flag: String::new(),
            expand_prefix: if panel_rows.is_empty() {
                ' '
            } else if expanded {
                '▾'
            } else {
                '▸'
            },
            expanded,
            row_style: Style::default(),
            address_style: Style::default(),
            inbound_flag_style: Style::default(),
            exit_style: Style::default(),
            port_style: Style::default(),
            protocol_style: Style::default(),
            config_style: Style::default(),
            border_style: Style::default(),
            prefix_style: Style::default(),
            panel_selected_style: Style::default(),
            panel_selected: None,
            panel_ips: String::new(),
            panel_show_ips: true,
            panel_resolve_hint: false,
            panel_rows,
        }
    }

    /// The approximation marker is scoped to the REPRESENTATIVE link's own
    /// protocol — the same link the cell describes (decision 16). A `Protocol`
    /// row is shared across endpoints (identity excludes host/port) and an
    /// endpoint carries several links, so "the endpoint has an unrosterable `fp`
    /// somewhere" would mark a verdict that came from a roster-mapped sibling —
    /// which is the one thing the marker must never mean.
    #[test]
    fn approximation_marker_follows_the_representative_link() {
        use crate::ops::profiles::test_support::fake_row;
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 3); // p100, p101, p102
        let rep = row
            .representative_link_index(true)
            .expect("a representative");
        let rep_id = row.links[rep].protocol_id;
        let sibling_id = row.links[(rep + 1) % row.links.len()].protocol_id;

        // A sibling carrying an unrosterable id must NOT mark the row.
        row.protocols
            .get_mut(&sibling_id)
            .expect("sibling")
            .security
            .fp = Some(String::from("qq"));
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert!(!text.contains('~'), "sibling-only: {text:?}");

        // The representative's own protocol carrying it MUST.
        row.protocols.get_mut(&rep_id).expect("rep").security.fp = Some(String::from("qq"));
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert!(text.ends_with('~'), "representative: {text:?}");

        // A roster id, and the two spellings of "no fingerprint requested", are
        // honoured as specified and unmarked.
        for fp in ["chrome", "firefox", "", "unsafe"] {
            row.protocols.get_mut(&rep_id).expect("rep").security.fp = Some(String::from(fp));
            let (text, _) = compute_test_cell(&row, true, &theme);
            assert!(!text.contains('~'), "fp={fp:?} honoured: {text:?}");
        }
    }

    /// The marker appends to whatever the cell already shows — it is a
    /// provenance note about the measurement, never a replacement for it.
    #[test]
    fn approximation_marker_composes_with_the_verdict() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::Latency;
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 1);
        let rep_id = row.links[0].protocol_id;
        row.links[0].latency = Latency::real(42);
        row.protocols.get_mut(&rep_id).expect("rep").security.fp = Some(String::from("qq"));
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert!(text.contains("42"), "the measurement survives: {text:?}");
        assert!(text.ends_with('~'), "and carries the marker: {text:?}");
    }

    /// Regression: multi-protocol endpoint — the cell describes the
    /// REPRESENTATIVE link (the minimum of the decision-16 key), never the raw
    /// `selected_protocol` and never "any link". A failed sibling must not paint
    /// the row red while the endpoint's own tier is a success band, and the
    /// marker must appear once no link has a clean measurement left.
    #[test]
    fn test_cell_follows_the_representative_link() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, Latency, ProfileErr};
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 3); // p100, p101, p102
        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        row.links[1].latency = Latency::real_with_ip(40, None);
        // p102 stays untested.

        // The representative is p101 (tier 0), so its delay is what the row
        // shows — whatever the selection is.
        for selected in [0, 1, 2] {
            row.selected_protocol = selected;
            let (text, _) = compute_test_cell(&row, true, &theme);
            assert!(text.contains("40"), "representative delay: {text:?}");
            assert!(!text.contains("real"), "no marker: {text:?}");
        }

        // Every link failed → no clean measurement remains → the marker, from
        // the representative's kind (real ranks above fast).
        row.links[1].latency = Latency::default();
        row.links[1].error = Some(ErrorInfo {
            kind: ProfileErr::Fast,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        row.links[2].error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        row.selected_protocol = 1;
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(text, "[real]");
    }

    /// A link carrying BOTH a fast measurement and a real failure (tier 3)
    /// beside a sibling whose fast measurement is clean (tier 1): the endpoint's
    /// tier is 1, so the cell must show the clean measurement. Selecting by
    /// lowest-delay MEASURED (error-blind) picked the failing link — whose delay
    /// is lower — and rendered its marker on a row the ordering law had placed in
    /// the measurement band. This state is routine mid-batch: the failing link is
    /// a previous run's result, the clean one landed seconds ago.
    #[test]
    fn test_cell_ignores_a_marker_on_a_link_worse_than_the_endpoints_tier() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, Latency, ProfileErr};
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 2);
        row.links[0].latency = Latency::real(12);
        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        row.links[1].latency = Latency::real(20);

        // `select_best_measured_link` would pick links[0] (12 < 20) — the cell
        // must not follow it.
        let mut probing = row.clone();
        probing.select_best_measured_link();
        assert_eq!(probing.selected_protocol, 0, "the error-blind rule picks A");

        let (text, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(
            text, " 20+1! ",
            "the clean measurement shows, separated from the sibling-failure badge"
        );
    }

    /// A link that carries both a measurement and a failure marker shows the
    /// MARKER. A failed real probe keeps its fast latency in `profile_stats`
    /// (`apply_test_result` preserves the measurement when it writes the
    /// marker), so rendering that delay would present a failed profile as a
    /// working one — and the ordering law already ranks the same link in an
    /// error tier, so a delay here made the cell and the sort key two
    /// different laws.
    #[test]
    fn test_cell_failure_marker_beats_the_links_own_delay() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, Latency, ProfileErr};
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 1);
        row.links[0].latency = Latency::real(44);
        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Fast,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        let (text, _style) = compute_test_cell(&row, true, &theme);
        assert_eq!(text, "[fast]", "the marker must win over a stale delay");
        assert!(!text.contains("44"), "no delay over a marker: {text:?}");

        // The delay is displayable again once the marker is gone — the TTL
        // sweep is the only remover.
        row.links[0].error = None;
        let (text, _style) = compute_test_cell(&row, true, &theme);
        assert!(
            text.contains("44"),
            "a clean measurement still shows: {text:?}"
        );
    }

    #[test]
    fn test_cell_badge_counts_non_representative_failures() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, Latency, ProfileErr};
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 2);
        row.links[1].error = Some(ErrorInfo {
            kind: ProfileErr::Fast,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(
            text.trim_end(),
            "+1!",
            "the empty representative cell carries the badge"
        );
        assert_eq!(text.len(), 7, "the badge stays inside the Test column");

        row.links[0].latency = Latency::real(1234);
        let (text, _) = compute_test_cell(&row, true, &theme);
        assert_eq!(text.len(), 7, "a measured cell plus badge stays in width");
        assert!(
            text.contains('!'),
            "the badge survives a measured cell: {text:?}"
        );
    }

    #[test]
    fn panel_state_token_derives_alive_and_failed() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, Latency, ProfileErr};
        let mut row = fake_row(1, "1.2.3.4", 1);
        row.links[0].latency = Latency::real(40);
        row.links[0].stab_mask = 1;
        row.links[0].stab_len = 1;
        assert_eq!(link_state_token(&row, &row.links[0]), "Alive");
        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Fast,
            text: "timeout".into(),
            stage: None,
            cause: None,
        });
        assert_eq!(link_state_token(&row, &row.links[0]), "Degraded");
        row.links[0].stab_mask = 0;
        row.links[0].stab_len = 0;
        row.links[0].latency = Latency::default();
        assert_eq!(link_state_token(&row, &row.links[0]), "Failed");
    }

    #[test]
    fn expanded_row_height_includes_gap() {
        let row = sample_row(true, vec![sample_panel_row("●"), sample_panel_row("○")]);
        // 1 endpoint + 2 two-line cards + IPs/border rows + 1 gap.
        assert_eq!(row.height(0), 9);
        let collapsed = sample_row(false, vec![]);
        assert_eq!(collapsed.height(0), 1);
        let mut literal = sample_row(true, vec![sample_panel_row("●")]);
        literal.panel_show_ips = false;
        assert_eq!(literal.height(0), 6, "IP-literal panel drops the IPs line");
    }

    #[tokio::test]
    async fn expanded_panel_shows_ips_for_domains_only() {
        use crate::ops::profiles::test_support::{fake_row, test_state};
        let state = test_state(Vec::new()).await;
        let theme = state.theme();
        let mut domain = fake_row(1, "example.com", 2);
        domain.expanded = true;
        let mut literal = fake_row(2, "1.2.3.4", 2);
        literal.expanded = true;
        let rows = [&domain, &literal];
        let built = build_display_rows(&rows, 0, &state, theme);
        assert!(
            built[0].panel_show_ips,
            "domain-host row shows resolved IPs"
        );
        assert!(
            built[0].panel_ips.contains("10.0.0.1"),
            "persisted resolved IPs render even with an empty display cache"
        );
        assert!(
            !built[1].panel_show_ips,
            "IP-literal row hides resolved IPs"
        );
    }

    #[test]
    fn truncate_host_keeps_the_domain() {
        // A long subdomain elides its tail; the registrable domain survives.
        // 36-cell host, 33-cell column: 20 subdomain cells + `….example.com`.
        assert_eq!(
            truncate_host(
                "abcdefghijklmnopqrstuvwxyz.example.com",
                33,
                &mut FmtBuf::default()
            ),
            "abcdefghijklmnopqrst….example.com"
        );
        // Fits: verbatim.
        assert_eq!(
            truncate_host("edge-a.example", 33, &mut FmtBuf::default()),
            "edge-a.example"
        );
        // IP literals right-truncate with an ellipsis.
        assert_eq!(
            truncate_host("2001:db8::dead:beef", 10, &mut FmtBuf::default()),
            "2001:db8:…"
        );
    }

    #[test]
    fn default_mimic_ports_follow_the_transport() {
        use leas_proto::proto_spec::TransportType;
        assert!(default_mimic_ports(TransportType::Tcp).contains(&443));
        assert!(default_mimic_ports(TransportType::Tcp).contains(&8080));
        assert!(default_mimic_ports(TransportType::Ws).contains(&8443));
        assert!(default_mimic_ports(TransportType::Grpc).contains(&8443));
        assert!(default_mimic_ports(TransportType::Grpc).contains(&443));
        assert!(!default_mimic_ports(TransportType::Grpc).contains(&8080));
        assert!(default_mimic_ports(TransportType::Kcp).contains(&443));
    }

    #[test]
    fn default_mimic_port_reads_the_representative_transport() {
        use crate::ops::profiles::test_support::fake_row;
        let mut row = fake_row(1, "1.2.3.4", 1);
        let representative = row.representative_link_index(true);
        assert!(
            is_default_mimic_port(&row, representative),
            "tcp/443 is a mimic port"
        );
        row.endpoint.port = 12345;
        assert!(
            !is_default_mimic_port(&row, representative),
            "an unusual port is not highlighted"
        );
    }

    #[test]
    fn flag_cell_pins_both_capability_forms() {
        // Emoji form: `<flag> <ISO>`, 5 cells (D14). Fallback: bare ISO.
        assert_eq!(flag_cell(Some("NL"), true), "🇳🇱 NL");
        assert_eq!(flag_cell(Some("NL"), false), "NL   ");
        // Unknown country is the neutral glyph in both forms.
        assert_eq!(flag_cell(None, true), "—");
        assert_eq!(flag_cell(None, false), "—");
    }

    #[test]
    fn inbound_flag_highlights_only_a_known_different_exit() {
        let inbound: Vec<std::net::IpAddr> = ["10.0.0.1", "10.0.0.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        // No outbound known (hence no outbound flag): plain.
        assert!(!inbound_flag_highlight(&inbound, None));
        // Nothing inbound known: a verdict from one side only is no verdict.
        assert!(!inbound_flag_highlight(
            &[],
            Some("8.8.8.8".parse().unwrap())
        ));
        // Same address, either slot: direct, plain.
        assert!(!inbound_flag_highlight(
            &inbound,
            Some("10.0.0.1".parse().unwrap())
        ));
        assert!(!inbound_flag_highlight(
            &inbound,
            Some("10.0.0.2".parse().unwrap())
        ));
        // Exit elsewhere: multi-hop.
        assert!(inbound_flag_highlight(
            &inbound,
            Some("8.8.8.8".parse().unwrap())
        ));
    }

    #[test]
    fn protocol_and_config_cells_split_kind_from_stack() {
        use crate::ops::profiles::test_support::fake_row;
        let row = fake_row(1, "1.2.3.4", 1);
        // The test row is a vless protocol over tcp with no security layer.
        assert_eq!(protocol_cell(&row, true), "     vless");
        assert_eq!(protocol_cell(&row, true).len(), PROTOCOL_WIDTH);
        assert_eq!(config_cell(&row, true), "tcp/none");
        // A row without an active protocol keeps the placeholder.
        let linkless = fake_row(2, "5.6.7.8", 0);
        assert_eq!(protocol_cell(&linkless, true).trim(), "—");
        assert_eq!(config_cell(&linkless, true), "—");
    }

    #[test]
    fn panel_window_follows_selected_sub_row() {
        // Lists that fit are never windowed.
        assert_eq!(panel_window(3, Some(2), 8), 0);
        assert_eq!(panel_window(8, Some(7), 8), 0);
        // A 23-row list centers the selection and clamps at both ends.
        assert_eq!(panel_window(23, Some(0), 8), 0);
        assert_eq!(panel_window(23, Some(9), 8), 5);
        assert_eq!(panel_window(23, Some(22), 8), 15);
        // No selection (endpoint row focused) shows the top of the list.
        assert_eq!(panel_window(23, None, 8), 0);
    }

    #[test]
    fn panel_height_is_capped_at_eight_sub_rows() {
        let capped = sample_row(true, (0..20).map(|_| sample_panel_row("○")).collect());
        // 8 two-line cards + IPs/borders + gap.
        assert_eq!(capped.height(0), 21);
        // Shorter lists keep their exact panel height.
        let short = sample_row(true, (0..7).map(|_| sample_panel_row("○")).collect());
        assert_eq!(short.height(0), 19);
    }

    #[test]
    fn panel_renders_two_line_variant_card() {
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut pr = sample_panel_row("●");
        // A config value wider than its 14-cell column (the cell clips it):
        // without the deliberate 1-cell gap the latency text would run into
        // the clipped config.
        pr.config_type = "splithttp/reality".to_string();
        pr.delay = "1234ms".to_string();
        let mut row = sample_row(true, vec![pr]);
        row.row_style = ThemeStyles::table_row_normal(&theme);
        let col_widths = vec![1u16, 2, 7, 1, 4, 34, 2, 4, 4, 24, 3, 7, 1, 16, 7, 1];
        let mut col_xs = Vec::with_capacity(col_widths.len());
        let mut x = 0u16;
        for w in &col_widths {
            col_xs.push(x);
            x += w;
        }
        let mut buf = Buffer::empty(Rect::new(0, 0, 120, 21));

        row.render(
            &col_xs,
            &col_widths,
            &(0..col_xs.len()).collect::<Vec<_>>(),
            &mut buf,
            0,
            20,
            120,
        );

        let line1: String = (0..120).map(|x| buf[(x, 3)].symbol()).collect();
        let line2: String = (0..120).map(|x| buf[(x, 4)].symbol()).collect();
        assert!(
            line1.contains("splithttp/reality") && !line1.contains("1234ms"),
            "line 1 carries config only: {line1:?}"
        );
        assert!(
            line2.contains("real 1234ms"),
            "line 2 carries the measurement: {line2:?}"
        );
    }

    #[test]
    fn windowed_panel_renders_selected_window_and_range() {
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = sample_row(
            true,
            (0..23)
                .map(|i| {
                    let mut pr = sample_panel_row("●");
                    pr.proto_id_hex = format!("{i:08x}");
                    pr
                })
                .collect(),
        );
        row.row_style = ThemeStyles::table_row_normal(&theme);
        row.panel_selected_style = ThemeStyles::panel_row_selected(&theme);
        row.panel_selected = Some(9);
        // Real column geometry (118 cells) so the panel draws at its
        // production width. Keep in step with the `Column::new` widths in
        // `columns()` — this literal is a copy, so a width change there must
        // change it here too (the Test column is 7: 6 for `[value]` plus the
        // `~` approximation marker).
        let col_widths = vec![1u16, 2, 7, 1, 4, 34, 2, 4, 4, 24, 3, 7, 1, 16, 7, 1];
        let mut col_xs = Vec::with_capacity(col_widths.len());
        let mut x = 0u16;
        for w in &col_widths {
            col_xs.push(x);
            x += w;
        }
        let mut buf = Buffer::empty(Rect::new(0, 0, 120, 21));

        row.render(
            &col_xs,
            &col_widths,
            &(0..col_xs.len()).collect::<Vec<_>>(),
            &mut buf,
            0,
            20,
            120,
        );

        // Window = panel rows 5..13 (centered on the selected 9): the first
        // visible sub-row line carries row 5's id, not row 0's.
        let first_line: String = (0..120).map(|x| buf[(x, 3)].symbol()).collect();
        assert!(
            first_line.contains("00000005"),
            "window must start at the selected window: {first_line:?}"
        );
        assert!(
            !first_line.contains("00000000"),
            "row 0 must be scrolled out of view: {first_line:?}"
        );
        // The bottom border carries the visible range + total.
        let separator: String = (0..120).map(|x| buf[(x, 19)].symbol()).collect();
        assert!(
            separator.contains("6-13/23"),
            "range label missing: {separator:?}"
        );
        // The selected sub-row (global 9 -> local 4 -> y = 3 + 4*2) keeps
        // the reverse highlight.
        assert_eq!(buf[(1, 11)].style().bg, Some(ratatui::style::Color::Reset));
        // Nothing is written at or past the clip line (y=20).
        for x in 0..120u16 {
            assert_eq!(buf[(x, 20)].symbol(), " ");
        }
    }

    #[test]
    fn selected_sub_row_reverse_highlights_full_width() {
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = sample_row(true, vec![sample_panel_row("●"), sample_panel_row("○")]);
        row.row_style = ThemeStyles::table_row_normal(&theme);
        row.panel_selected_style = ThemeStyles::panel_row_selected(&theme);
        row.panel_selected = Some(0);
        let col_xs: Vec<u16> = (0..18).collect();
        let col_widths = vec![1u16; 18];
        let mut buf = Buffer::empty(Rect::new(0, 0, 40, 20));

        // Simulate the DataTable's endpoint-row highlight: the whole row
        // (including the expanded panel area) sits on `surface`.
        for x in 0..17u16 {
            for y in 0..8u16 {
                buf[(x, y)].set_style(ThemeStyles::table_row_selected(&theme));
            }
        }

        row.render(
            &col_xs,
            &col_widths,
            &(0..col_xs.len()).collect::<Vec<_>>(),
            &mut buf,
            0,
            20,
            40,
        );

        // Panel starts at y=1; sub-row 0 spans y=3..5, sub-row 1 y=5..7.
        assert_eq!(
            buf[(1, 3)].style().bg,
            Some(ratatui::style::Color::Reset),
            "selected sub-row must use the common background (reverse highlight)"
        );
        assert_eq!(
            buf[(13, 4)].style().bg,
            Some(ratatui::style::Color::Reset),
            "reverse highlight must span the full sub-row width"
        );
        assert_eq!(
            buf[(1, 5)].style().bg,
            Some(theme.color("bg.highlight").into()),
            "unselected sub-row keeps the endpoint highlight background"
        );
    }

    #[test]
    fn panel_bottom_border_does_not_touch_next_row() {
        let row0 = sample_row(true, vec![sample_panel_row("●"), sample_panel_row("○")]);
        let row1 = sample_row(false, vec![]);
        let mut row1 = row1;
        row1.indicator = "1".to_string();
        let col_xs: Vec<u16> = (0..18).collect();
        let col_widths = vec![1u16; 18];
        let mut buf = Buffer::empty(Rect::new(0, 0, 40, 20));

        row0.render(
            &col_xs,
            &col_widths,
            &(0..col_xs.len()).collect::<Vec<_>>(),
            &mut buf,
            0,
            20,
            40,
        );
        row1.render(
            &col_xs,
            &col_widths,
            &(0..col_xs.len()).collect::<Vec<_>>(),
            &mut buf,
            9,
            20,
            125,
        );

        // Panel height 7 sits at y=1..8: bottom-left corner at y=7.
        assert_eq!(buf[(0, 7)].symbol(), "\u{2570}"); // ╰
        // y=8 is the blank gap line — the next row must not start there.
        assert_eq!(buf[(0, 8)].symbol(), " ");
        // Next row's content starts at y=9, untouched by the panel.
        assert_eq!(buf[(0, 9)].symbol(), "1");
    }

    #[test]
    fn scroll_offset_reaches_last_row_when_tail_expanded() {
        // 30 collapsed + 10 expanded (6 lines), 40-line viewport (37 inner).
        let mut heights = [1u16; 40];
        for h in heights.iter_mut().skip(30) {
            *h = 6;
        }
        let offset = compute_scroll_offset(heights.len(), |index| heights[index], 39, 40);
        // Rows from the offset must fit the viewport…
        let fit: u16 = heights[offset..].iter().sum();
        assert!(fit <= 37);
        // …and the selected (last) row must be inside it.
        let sel_start: u16 = heights[offset..39].iter().sum();
        assert!(sel_start + 6 <= 37);
    }

    #[test]
    fn scroll_offset_small_list_stays_top() {
        let heights = [1u16; 5];
        assert_eq!(
            compute_scroll_offset(heights.len(), |index| heights[index], 4, 40),
            0
        );
    }

    #[test]
    fn scroll_offset_centers_mid_list() {
        // 100 one-line rows, 21-line viewport (18 inner) → row 50 centered
        // at line 8 → offset 42.
        let heights = [1u16; 100];
        assert_eq!(
            compute_scroll_offset(heights.len(), |index| heights[index], 50, 21),
            42
        );
    }

    #[test]
    fn scroll_offset_does_not_push_selection_offscreen() {
        // Selection in the middle of a tall list must stay visible.
        let heights = [1u16; 40];
        let offset = compute_scroll_offset(heights.len(), |index| heights[index], 20, 21);
        assert!(offset <= 20);
        let sel_start: u16 = heights[offset..20].iter().sum();
        assert!(sel_start < 18);
    }

    #[test]
    fn rows_taller_than_viewport_do_not_blank_table() {
        // heights where the selected (tall) row exceeds the viewport:
        // old code produced offset == len → nothing rendered.
        let heights = [1u16, 1, 1, 1, 1, 10];
        let offset = compute_scroll_offset(heights.len(), |index| heights[index], 5, 8);
        assert!(
            offset < heights.len(),
            "offset must stay inside the row list"
        );
    }

    #[test]
    fn scroll_offset_tall_selected_row_mid_list_stays_inside() {
        // Expanded row in the middle of the list: the offset must never
        // escape the row list even though the row is taller than the viewport.
        let heights = [1u16, 1, 10, 1, 1];
        let offset = compute_scroll_offset(heights.len(), |index| heights[index], 2, 8);
        assert_eq!(offset, 2, "offset must select the tall row, not exceed it");
    }

    #[test]
    fn scroll_offset_returns_row_index_for_mixed_heights() {
        let heights = [3, 10, 8, 8, 8];
        assert_eq!(
            compute_scroll_offset(heights.len(), |index| heights[index], 1, 14),
            1
        );
    }

    #[test]
    fn scroll_offset_converts_line_position_after_expanded_prefix() {
        let heights = [8, 8, 8, 1, 1, 1, 1, 1];
        assert_eq!(
            compute_scroll_offset(heights.len(), |index| heights[index], 5, 8),
            3
        );
    }

    /// A selection move patches only the two affected rows: the rest of the
    /// cached list must be identical (same allocation content), and the styles
    /// must swap.
    #[tokio::test]
    async fn selection_move_patches_styles_without_rebuilding_the_list() {
        use crate::ops::profiles::test_support::test_state;
        let rows = vec![
            endpoint_row(1, "a.example", 443),
            endpoint_row(2, "b.example", 443),
            endpoint_row(3, "c.example", 443),
        ];
        let state = test_state(rows).await;
        let theme = state.theme();
        let refs: Vec<&leas_db::models::EndpointRow> = state.endpoints.iter().collect();

        let first = build_display_rows(&refs, 0, &state, theme);
        assert_eq!(first[0].row_style, ThemeStyles::table_row_selected(theme));
        assert_eq!(first[1].row_style, ThemeStyles::table_row_normal(theme));

        // Move the selection: row 0 and row 1 restyle, row 2 is untouched.
        let moved = build_display_rows(&refs, 1, &state, theme);
        assert_eq!(moved[0].row_style, ThemeStyles::table_row_normal(theme));
        assert_eq!(moved[1].row_style, ThemeStyles::table_row_selected(theme));
        assert_eq!(moved[2].row_style, ThemeStyles::table_row_normal(theme));
        assert_eq!(moved.len(), 3);

        // Same selection again: still consistent (cache hit).
        let again = build_display_rows(&refs, 1, &state, theme);
        assert_eq!(again[1].row_style, ThemeStyles::table_row_selected(theme));
        assert_eq!(again[0].row_style, ThemeStyles::table_row_normal(theme));
    }

    /// Minimal `EndpointRow` with just enough to be filtered and described:
    /// host + port drive the search filter; no links (linkless endpoints must
    /// render without sub-rows and without an active protocol).
    fn endpoint_row(id: i64, host: &str, port: i32) -> EndpointRow {
        use leas_db::models::Endpoint;
        EndpointRow {
            endpoint: Endpoint {
                id: leas_db::models::EndpointId::new(id),
                domain: host.to_string(),
                sub_domain: String::new(),
                port: port as u16,
                ports: Vec::new(),
                last_source: None,
                manual_protocol_override: None,
                resolved_at: None,
                created_at: crate::ops::profiles::test_support::ts(0),
                links: toasty::Deferred::default(),
                group_links: toasty::Deferred::default(),
            },
            resolved_ips: Vec::new(),
            links: Vec::new(),
            protocols: std::collections::HashMap::new(),
            selected_protocol: 0,
            expanded: false,
        }
    }

    #[tokio::test]
    async fn footer_row_resolves_within_the_loaded_page() {
        // `selected_index` indexes the PAGE (the query applied the filter), so
        // the footer must describe that row — never `endpoints[selected_index]`
        // resolved against a different list, which would name another server.
        let dir = tempfile::tempdir().unwrap();
        let db = std::sync::Arc::new(
            leas_db::Database::open(dir.path().join("t.db"))
                .await
                .unwrap(),
        );
        let mut state = AppState::new(db, leas_config::AppConfig::default()).await;
        state.endpoints = vec![
            endpoint_row(1, "alpha.example", 443),
            endpoint_row(2, "beta.example", 8443),
            endpoint_row(3, "gamma.example", 443),
        ];
        state.page_total = 3;
        state.selected_index = 1;

        let row = footer_row(&state).expect("row should exist");
        assert_eq!(row.endpoint.id.get(), 2);
    }

    fn test_theme() -> opaline::Theme {
        crate::ui::theme::load("tokyo-night").unwrap()
    }

    /// A DNS endpoint the probe REACHED cannot carry the `[name]` marker.
    ///
    /// The marker says "this name does not resolve", but the transport
    /// measurement says the opposite: the probe dialed the NAME and the OS
    /// resolved it. The two cannot both be true, and the measurement is the
    /// fresher fact — the resolution is not persisted by the probe, so the
    /// endpoint's address set can be empty while the probe reached it.
    #[test]
    fn a_reached_dns_endpoint_does_not_carry_the_name_marker() {
        let theme = test_theme();
        // Unresolved AND measured: the marker would contradict the
        // measurement.
        let (t, _) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: true,
                    resolved: false,
                },
                transport_measured: true,
                ..Default::default()
            },
            &theme,
        );
        assert_ne!(
            t, "[name]",
            "the transport succeeded, so the name DID resolve: {t}"
        );
        // Unresolved and UNMEASURED: the marker stands — nothing says the
        // name resolved.
        let (t, _) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: true,
                    resolved: false,
                },
                transport_measured: false,
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, "[name]", "nothing was measured, so the marker stands");
    }

    /// S7: the server accepted the config and the destination did not answer.
    /// The label is `[dest]` — a status beside the auth glyph — and must NOT be
    /// `[real]`, which would claim the config failed while the ack says
    /// otherwise. A real failure at any OTHER stage keeps `[real]`.
    #[test]
    fn test_cell_shows_dest_only_for_a_target_stage_failure_after_an_ok_ack() {
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let facts = |dest: bool, failure: Option<TestFailure>| RealCellFacts {
            dns: DnsFacts {
                is_dns: false,
                resolved: true,
            },
            untestable: false,
            purged: None,
            failure,
            dest,
            active_delay: None,
            transport_measured: true,
        };

        let (t, _) = test_cell_content(&facts(true, Some(TestFailure::Real)), &theme);
        assert_eq!(t, "[dest]", "auth ok + target stage is the egress status");

        let (t, _) = test_cell_content(&facts(false, Some(TestFailure::Real)), &theme);
        assert_eq!(t, "[real]", "no target-stage evidence keeps the marker");

        let (t, _) = test_cell_content(&facts(true, None), &theme);
        assert_eq!(t, "[dest]", "the status stands even without a marker class");
    }

    /// The purge verdict outranks the delay the link still carries from phase 1
    /// — the row is retired, and its only reachable position is Purgatory/All.
    #[test]
    fn test_cell_shows_the_purge_label_over_a_delay() {
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let (t, _s) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: false,
                purged: Some("mitm"),
                failure: None,
                active_delay: Some(12),
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, "[mitm]", "the verdict replaces the delay");

        // A row with no verdict is unchanged by the new slot.
        let (t, _) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: false,
                purged: None,
                failure: None,
                active_delay: Some(12),
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, " 12 ");
    }

    /// A retired row that also carries an untestable marker shows the verdict:
    /// the purge verdict is later and stronger than the refusal it superseded
    /// (ADR 0003 amendment, 2026-11-26). `[n-a]` stays for a live row.
    #[test]
    fn purge_label_outranks_the_untestable_marker() {
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let (t, _) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: true,
                purged: Some("mitm"),
                failure: Some(TestFailure::Real),
                active_delay: None,
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, "[mitm]", "the retirement is what the row IS");
        let (t, _) = test_cell_content(
            &RealCellFacts {
                untestable: true,
                purged: None,
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, "[ n-a]", "a live row keeps the refusal status");
    }

    #[test]
    fn test_cell_colors_delay_by_threshold() {
        let theme = test_theme();
        let (t, s) = test_cell_content(
            &RealCellFacts {
                active_delay: Some(12),
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, " 12 ");
        assert_eq!(s.fg, Some(theme.color("success").into()));
        let (t, s) = test_cell_content(
            &RealCellFacts {
                active_delay: Some(612),
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, " 612");
        assert_eq!(s.fg, Some(theme.color("warning").into()));
        let (t, s) = test_cell_content(
            &RealCellFacts {
                active_delay: Some(1234),
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, "1234");
        assert_eq!(s.fg, Some(theme.color("error").into()));
    }

    #[test]
    fn test_cell_blank_without_measurement() {
        let theme = test_theme();
        let (t, _) = test_cell_content(&RealCellFacts::default(), &theme);
        assert_eq!(t, "      ");
    }

    #[test]
    fn test_cell_shows_name_when_dns_unresolved() {
        let theme = test_theme();
        let (t, s) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: true,
                    resolved: false,
                },
                active_delay: Some(12),
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, "[name]");
        assert_eq!(s.fg, Some(theme.color("error").into()));
        // Resolved DNS name behaves like a normal host.
        let (t, _) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: true,
                    resolved: true,
                },
                active_delay: Some(12),
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, " 12 ");
    }

    #[test]
    fn test_cell_labels_persisted_failure_markers() {
        let theme = test_theme();
        // A failure marker outranks the link's OWN measurement: a failed probe
        // keeps its latency stored, and rendering it would hide a failure the
        // ordering law already ranks in an error tier.
        let (t, _s) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: false,
                purged: None,
                failure: Some(TestFailure::Real),
                active_delay: Some(12),
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, "[real]");
        let (t, _s) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: false,
                purged: None,
                failure: Some(TestFailure::Fast),
                active_delay: Some(12),
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, "[fast]");
        // Both marker classes present with no delay → [real]: real-err
        // (tier 3) ranks above fast-err (tier 4), the real check being the
        // deeper probe (T20 flip).
        let (t, s) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: false,
                purged: None,
                failure: Some(TestFailure::Real),
                active_delay: None,
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, "[real]");
        assert_eq!(s.fg, Some(theme.color("error").into()));
        // Only a fast-class failure marker with no delay → [fast].
        let (t, _s) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: false,
                purged: None,
                failure: Some(TestFailure::Fast),
                active_delay: None,
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, "[fast]");
        // No failure markers → the delay shows even when untested links exist.
        let (t, _) = test_cell_content(
            &RealCellFacts {
                active_delay: Some(30),
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, " 30 ");
    }

    #[test]
    fn untestable_marker_outranks_a_measured_delay() {
        let theme = test_theme();
        // A stored (fast) delay must not hide the "cannot be tested" status —
        // that is the whole point of the marker.
        let (t, s) = test_cell_content(
            &RealCellFacts {
                untestable: true,
                active_delay: Some(12),
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(
            t, "[ n-a]",
            "the engine was never asked, so the label must not claim the probe failed"
        );
        assert_eq!(s.fg, Some(theme.color("error").into()));
        // A genuine failure marker outranks a measured delay too — the marker
        // is the later, deeper statement about the link.
        let (t, _s) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: false,
                    resolved: true,
                },
                untestable: false,
                purged: None,
                failure: Some(TestFailure::Real),
                active_delay: Some(12),
                transport_measured: false,
                dest: false,
            },
            &theme,
        );
        assert_eq!(t, "[real]");
        // DNS-unresolved stays the deepest state.
        let (t, _) = test_cell_content(
            &RealCellFacts {
                dns: DnsFacts {
                    is_dns: true,
                    resolved: false,
                },
                untestable: true,
                ..Default::default()
            },
            &theme,
        );
        assert_eq!(t, "[name]");
    }

    /// The expand affordance is a `▸`/`▾` chevron in column 0's gap cell,
    /// immediately before the Flag column. It used to be a `+`/`-` inside the
    /// Address cell, which both read as a near-invisible hairline and stole a
    /// cell from the host.
    #[rstest]
    #[case::collapsed('▸')]
    #[case::expanded('▾')]
    fn expand_chevron_sits_before_the_flag_column(#[case] glyph: char) {
        let mut row = sample_row(
            glyph == '▾',
            vec![sample_panel_row("●"), sample_panel_row("○")],
        );
        row.indicator = "●".to_string();
        row.address_str = "host.example.com".to_string();

        // The real grid geometry: status 2, Flag 5, Address 30.
        let col_widths = vec![2u16, 5, 30];
        let mut col_xs = Vec::new();
        let mut x = 0u16;
        for (i, w) in col_widths.iter().enumerate() {
            col_xs.push(x);
            x += w;
            if i + 1 < col_widths.len() {
                x += 1; // column_spacing(1)
            }
        }
        let mut buf = Buffer::empty(Rect::new(0, 0, 60, 4));
        row.render(
            &col_xs,
            &col_widths,
            &(0..3).collect::<Vec<_>>(),
            &mut buf,
            0,
            4,
            125,
        );

        let line: String = (0..60).map(|x| buf[(x, 0)].symbol()).collect();
        assert_eq!(
            line.chars().nth(1),
            Some(glyph),
            "chevron in column 0's gap cell: {line:?}"
        );
        // It is a real chevron, never the old `+`/`-`.
        assert!(
            !line.contains('+') && !line.contains('-'),
            "no ASCII +/- marker survives: {line:?}"
        );
        // The host keeps its full column: it starts at the column's own x,
        // not one cell in.
        assert!(
            line.contains("host.example.com"),
            "host renders at full width: {line:?}"
        );
        assert!(
            !line.starts_with(" host.example.com"),
            "host is no longer inset by the marker cell: {line:?}"
        );
    }

    /// The table is frameless and has no vertical separator columns; the
    /// header and row geometry agree at 120 columns.
    #[test]
    fn grid_widths_fit_spacing_and_scrollbar_at_common_widths() {
        for width in [120u16, 100, 80] {
            let widths = grid_column_widths(width);
            let kept = widths.iter().filter(|&&w| w > 0).count();
            let total = widths.iter().sum::<u16>() + kept.saturating_sub(1) as u16;
            assert!(
                total <= width.saturating_sub(3),
                "width {width}: {total} cells > budget {} ({widths:?})",
                width.saturating_sub(3)
            );
            assert!(widths[2] > 0 && widths[7] > 0, "protected columns survive");
        }
        assert!(grid_column_widths(120).iter().all(|&w| w > 0));
        assert_eq!(grid_column_widths(100)[11], 0, "Exit drops at 100");
        assert!(grid_column_widths(100)[10] > 0, "Out stays at 100");
        assert_eq!(grid_column_widths(80)[11], 0, "Exit drops at 80");
    }

    #[tokio::test]
    async fn footer_shows_the_heartbeat_candidate_hint_for_the_selected_policy() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.config.heartbeat.enabled = true;
        *state
            .heartbeat
            .hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(crate::ops::heartbeat::CandidateHint {
                policy: leas_config::SwitchPolicy::SameCountry,
                count: 12,
                at: std::time::Instant::now(),
            });
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(100, 1)).unwrap();
        terminal
            .draw(|frame| {
                render_footer(frame, frame.area(), &state, state.theme());
            })
            .unwrap();
        let line: String = (0..100)
            .map(|x| terminal.backend().buffer()[(x, 0)].symbol())
            .collect();
        assert!(
            line.contains("Alive in same Country: 12"),
            "policy hint missing: {line:?}"
        );

        // Disabled Heartbeat shows no hint even if a stale one remains.
        state.config.heartbeat.enabled = false;
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(100, 1)).unwrap();
        terminal
            .draw(|frame| {
                render_footer(frame, frame.area(), &state, state.theme());
            })
            .unwrap();
        let line: String = (0..100)
            .map(|x| terminal.backend().buffer()[(x, 0)].symbol())
            .collect();
        assert!(
            !line.contains("Alive in same"),
            "disabled Heartbeat must hide the hint: {line:?}"
        );
    }

    #[tokio::test]
    async fn filter_strip_surfaces_state_mask_and_selection_count() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.multi_select.insert(1);
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(100, 1)).unwrap();
        terminal
            .draw(|frame| {
                render_filter_strip(frame, frame.area(), &state, state.theme());
            })
            .unwrap();
        let line: String = (0..100)
            .map(|x| terminal.backend().buffer()[(x, 0)].symbol())
            .collect();
        assert!(line.contains("States"), "state mask missing: {line:?}");
        assert!(
            line.contains("1 selected"),
            "selection count missing: {line:?}"
        );
    }

    #[tokio::test]
    async fn grid_renders_grouped_header_band() {
        let state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let rows = vec![sample_row(false, vec![])];
        let area = Rect::new(0, 0, 120, 20);
        let mut terminal =
            Terminal::new(ratatui::backend::TestBackend::new(area.width, area.height)).unwrap();
        terminal
            .draw(|frame| {
                render_data_grid(
                    frame,
                    area,
                    &rows,
                    state.selected_index,
                    &state,
                    state.theme(),
                );
            })
            .unwrap();
        let band: String = (0..area.width)
            .map(|x| terminal.backend().buffer()[(x, 1)].symbol())
            .collect();
        assert!(
            band.contains("Identity"),
            "identity group missing: {band:?}"
        );
        assert!(band.contains("Route"), "route group missing: {band:?}");
    }

    #[tokio::test]
    async fn grid_renders_without_separators_or_sort_arrow() {
        let state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let mut row = sample_row(false, vec![]);
        row.protocol_str = "vless".to_string();
        row.config_str = "tcp/reality".to_string();
        row.fast_str = " 12".to_string();
        row.test_str = " 20 ".to_string();
        let rows = vec![row];
        let area = Rect::new(0, 0, 160, 4);
        let mut terminal =
            Terminal::new(ratatui::backend::TestBackend::new(area.width, area.height)).unwrap();
        terminal
            .draw(|frame| {
                render_data_grid(
                    frame,
                    area,
                    &rows,
                    state.selected_index,
                    &state,
                    state.theme(),
                );
            })
            .unwrap();
        let header: String = (0..area.width)
            .map(|x| terminal.backend().buffer()[(x, 1)].symbol())
            .collect();
        assert!(header.contains("Address"), "the header renders: {header:?}");
        assert!(!header.contains("White"), "no White column: {header:?}");
        assert!(
            header.contains("Protocol"),
            "the header renders: {header:?}"
        );
        assert_eq!(header.matches('│').count(), 0, "no separators: {header:?}");
        assert!(
            !header.contains('↑') && !header.contains('↓'),
            "no sort arrow"
        );
        let data: String = (0..area.width)
            .map(|x| terminal.backend().buffer()[(x, 2)].symbol())
            .collect();
        assert_eq!(data.matches('│').count(), 0, "row separators: {data:?}");
    }

    /// The streak suffix: only a currently Alive link shows a run, and a
    /// real error erases it. The Stab cell carries it as `·n`.
    #[tokio::test]
    async fn streak_suffix_shows_only_for_an_alive_link() {
        use crate::ops::profiles::test_support::fake_row;
        use leas_db::models::{ErrorInfo, ProfileErr};
        let state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let theme = crate::ui::theme::load("tokyo-night").unwrap();
        let mut row = fake_row(1, "1.2.3.4", 1);
        row.links[0].last_seen_at = leas_db::models::now_epoch();
        row.links[0].stab_mask = 0b111;
        row.links[0].stab_len = 3;
        let rep = row.representative_link_index(false);
        assert_eq!(
            representative_streak(&row, rep, &state),
            Some(3),
            "three trailing successes"
        );
        let mut text = String::new();
        write_stab_cell(
            &mut text,
            &row,
            rep,
            &theme,
            representative_streak(&row, rep, &state),
        );
        assert_eq!(text, "3/3·3", "the streak rides the Stab cell as a suffix");

        row.links[0].error = Some(ErrorInfo {
            kind: ProfileErr::Real,
            text: "probe failed".into(),
            stage: None,
            cause: None,
        });
        assert_eq!(
            representative_streak(&row, rep, &state),
            None,
            "a real error has no streak"
        );

        row.links[0].error = None;
        row.links[0].stab_mask = 0b011;
        assert_eq!(
            representative_streak(&row, rep, &state),
            None,
            "a failed newest sample has no streak"
        );
    }
}
