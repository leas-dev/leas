use crate::AppState;
use crate::SettingsSection;
use crate::ui::FmtBuf;
use crate::ui::theme::ThemeStyles;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use std::borrow::Cow;
use std::sync::atomic::{AtomicU16, Ordering};

const SPINNER_CHARS: &[char] = &['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

static SPINNER_TICK: AtomicU16 = AtomicU16::new(0);

fn spinner_char() -> char {
    let tick = SPINNER_TICK.fetch_add(1, Ordering::Relaxed);
    SPINNER_CHARS[tick as usize % SPINNER_CHARS.len()]
}

/// The running task's `(done, total)`, read from the slot its kind sets.
///
/// Mirrors `ui::tasks::running_meters`; the status bar and the Tasks pane must
/// read the same slot or their numbers can disagree.
fn running_task_meters(state: &AppState) -> (u32, u32) {
    use Ordering::Relaxed;
    if let Some(m) = &state.batch_progress {
        return (m.main.done.load(Relaxed), m.main.total.load(Relaxed));
    }
    if let Some(m) = &state.fill_progress {
        return (m.look.done.load(Relaxed), m.look.total.load(Relaxed));
    }
    if let Some(m) = &state.maint_progress {
        let name = (m.name.done.load(Relaxed), m.name.total.load(Relaxed));
        let comp = (m.comp.done.load(Relaxed), m.comp.total.load(Relaxed));
        return match (name.1, comp.1) {
            (0, 0) => name,
            (0, _) => comp,
            _ => name,
        };
    }
    (0, 0)
}

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    let theme = state.theme();
    // Mode indicator prefix
    let mode_prefix = match &state.mode {
        crate::AppMode::Settings { mode } => match mode {
            crate::SettingsMode::Split { right, .. } => match right {
                crate::SplitRightPane::Form { section, .. } => status_bar_section_label(*section),
                crate::SplitRightPane::RoutingList { .. }
                | crate::SplitRightPane::RoutingForm { .. } => " Settings > Routing",
            },
        },
        crate::AppMode::AddServer { .. } => " Add Server",
        crate::AppMode::EditServer { .. } => " Edit Server",
        crate::AppMode::SpeedTestMenu { .. } => " Tests",
        crate::AppMode::ExportScope { .. } | crate::AppMode::ExportDestination { .. } => " Export",
        crate::AppMode::ExportPath { .. } => " Export File",
        crate::AppMode::BatchImport { .. } => " Batch Import",
        crate::AppMode::Help => " Help",
        _ => "",
    };

    // The status segment is rebuilt every frame; the old shape allocated a
    // `String` per branch and then a second one to prepend the mode prefix.
    let mut text_buf = FmtBuf::<96>::default();
    let (left_text, left_style): (&str, ratatui::style::Style) = if state.connecting {
        (
            text_buf.put(format_args!(" {} Connecting... ", spinner_char())),
            ThemeStyles::spinner(theme),
        )
    } else if state.speed_test_stop.load(Ordering::Relaxed) {
        (" ■ Stopping...", ThemeStyles::error(theme))
    } else if let Some(task) = &state.running_task {
        // The at-a-glance surface: the RUNNING task's name + done/total. The
        // Tasks pane carries the queue; both read the same meters.
        let (done, total) = running_task_meters(state);
        let text = match total {
            0 => text_buf.put(format_args!(" {} …", task.label)),
            _ => text_buf.put(format_args!(" {}: {done}/{total}", task.label)),
        };
        (text, ThemeStyles::warning(theme))
    } else if state.batch_progress.is_some() || !state.testing_profiles.is_empty() {
        let progress_text = state.batch_progress.as_ref().map_or(" Testing...", |m| {
            let done = m.main.done.load(Ordering::Relaxed);
            let total = m.main.total.load(Ordering::Relaxed);
            match total {
                0 => " Testing...",
                total => text_buf.put(format_args!(" Testing: {done}/{total}")),
            }
        });
        (progress_text, ThemeStyles::warning(theme))
    } else if let Some(m) = &state.maint_progress {
        use Ordering::Relaxed;
        let name = (m.name.done.load(Relaxed), m.name.total.load(Relaxed));
        let comp = (m.comp.done.load(Relaxed), m.comp.total.load(Relaxed));
        // Only a phase with a denominator renders: a Compact run shows no
        // Name (no lookups), a retry run shows no Comp (no merges) — the
        // same dead-second-label rule the bars follow. The table walk shows
        // only in the Actions-Log panel ("scan n/rows"), like the batch's
        // "planning n/m pages".
        let text = match (name.1, comp.1) {
            (0, 0) => " Maintenance...",
            (0, c) => text_buf.put(format_args!(" Comp: {}/{}", comp.0, c)),
            (n, 0) => text_buf.put(format_args!(" Name: {}/{}", name.0, n)),
            (n, c) => text_buf.put(format_args!(
                " Name: {}/{} · Comp: {}/{}",
                name.0, n, comp.0, c
            )),
        };
        (text, ThemeStyles::warning(theme))
    } else if let Some(err) = &state.connection_error {
        (
            text_buf.put(format_args!(" Error: {err}")),
            ThemeStyles::error(theme),
        )
    } else if state.connected {
        (" ● Connected", ThemeStyles::success(theme))
    } else {
        (" ○ Disconnected", ThemeStyles::hint(theme))
    };

    // Reserve the left segment first so the state word is never clipped.
    let left_cells = crate::ui::textfit::width(mode_prefix) + crate::ui::textfit::width(left_text);
    let budget = (area.width as usize).saturating_sub(left_cells);
    let mut hints_buf = FmtBuf::<256>::default();
    let hints = build_hints(state, &mut hints_buf);
    let right_text = fit_hints(hints.as_ref(), budget);
    let right_style = ThemeStyles::status_bar_hint(theme);

    // Split the row in CELLS into a left and a right rect: the hint block is
    // flush with the right edge by construction, so no blank run, no byte
    // `len()` and no wide-terminal ceiling (issue 077).
    let right_cells = u16::try_from(crate::ui::textfit::width(&right_text))
        .unwrap_or(u16::MAX)
        .min(area.width);
    let left_width = area.width - right_cells;
    let left_area = Rect {
        width: left_width,
        ..area
    };
    let right_area = Rect {
        x: area.x + left_width,
        width: right_cells,
        ..area
    };

    let mut spans = Vec::with_capacity(2);
    if !mode_prefix.is_empty() {
        spans.push(Span::styled(mode_prefix, left_style));
    }
    spans.push(Span::styled(left_text, left_style));

    let bg = ThemeStyles::status_bar_bg(theme);

    frame.render_widget(Paragraph::new(Line::from(spans)).style(bg), left_area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(right_text, right_style))).style(bg),
        right_area,
    );
}

/// Build context-sensitive keyboard hints for the right side of the status bar.
/// The one owner of the right-hand hint set: every key it names is live in the
/// state the screen is in.
///
/// It used to be a per-tab constant, so a confirmation dialog kept advertising
/// `[→] Expand` (and `q` there *cancels*, it does not quit), a filtered-empty
/// list still offered `Expand`, and the Settings tree never mentioned that `Tab`
/// leaves the screen. All four are asserted by
/// `docs/guides/tui/2026-10-14-132534-scenario-profiles-menus-states.md`.
fn build_hints<'a>(state: &AppState, buffer: &'a mut FmtBuf<256>) -> Cow<'a, str> {
    // A modal owns the keyboard: its own keys, nothing else.
    if state.confirmation.is_some() {
        return Cow::Borrowed(" [y] Confirm  [n/Esc] Cancel ");
    }
    if matches!(&state.mode, crate::AppMode::Help) {
        return Cow::Borrowed(" [Esc] Close help ");
    }
    match &state.mode {
        // Form modes own the keyboard: their field keys, not the pane's.
        crate::AppMode::AddServer { .. }
        | crate::AppMode::EditServer { .. }
        | crate::AppMode::ImportUrl { .. }
        | crate::AppMode::BatchImport { .. } => {
            Cow::Borrowed(" [Tab/Shift+Tab] Focus  [Enter] Save  [Esc] Cancel  [q/Ctrl+C] Quit ")
        }
        // One string for every list-shaped overlay: the keys are the same, so
        // splitting them into arms only invites the two copies to drift.
        // The Settings popup carries its own hints in its bottom border
        // (spec D9), so the app status bar does not repeat them.
        crate::AppMode::SpeedTestMenu { .. }
        | crate::AppMode::FilterPopup { .. }
        | crate::AppMode::Settings { .. } => Cow::Borrowed(""),
        crate::AppMode::ExportScope { .. } | crate::AppMode::ExportDestination { .. } => {
            Cow::Borrowed(" [↑↓] Navigate  [Enter] Select  [Esc] Close ")
        }
        crate::AppMode::ExportPath {
            overwrite: true, ..
        } => Cow::Borrowed(" [Y] Overwrite  [N] Cancel "),
        crate::AppMode::ExportPath { .. } => Cow::Borrowed(" [Enter] Write  [Esc] Cancel "),

        _ => {
            // Pane-shell hints (spec D2): keys are pane-scoped.
            match (state.focused_pane, state.pane1_tab) {
                (crate::FocusedPane::Pane1, crate::Pane1Tab::Profiles) => {
                    // `q` is text while the search field owns the keyboard
                    // (issue 050), so advertise only the chord that quits.
                    let quit = if state.search_focused {
                        "[Ctrl+C] Quit"
                    } else {
                        "[q/Ctrl+C] Quit"
                    };
                    if state.connected {
                        if state.search_focused {
                            Cow::Borrowed(buffer.put(format_args!(
                                " [Enter] Apply  [Esc] Clear  [Ctrl+D] Disconnect  [,] Settings  [?] Help  {quit} "
                            )))
                        } else {
                            Cow::Borrowed(
                                " [Ctrl+D] Disconnect  [,] Settings  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                            )
                        }
                    } else if state.connecting {
                        if state.search_focused {
                            Cow::Borrowed(buffer.put(format_args!(
                                " [Enter] Apply  [Esc] Clear  [,] Settings  [?] Help  {quit} "
                            )))
                        } else {
                            Cow::Borrowed(" [,] Settings  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ")
                        }
                    } else if state.search_focused {
                        Cow::Borrowed(buffer.put(format_args!(
                            " [Enter] Apply  [Esc] Clear  [Ctrl+U] Clear  {quit} "
                        )))
                    } else if !state.search_query.is_empty() {
                        // A prefix filter that matched nothing is not an empty
                        // store: say what filtered it out, and how to undo it.
                        if state.endpoints.is_empty() {
                            // A long query must not clip the Clear/Quit
                            // segments before `fit_hints` can drop a whole one.
                            Cow::Owned(format!(
                                " No match for \"{}\"  [Esc] Clear  {quit} ",
                                state.search_query
                            ))
                        } else {
                            Cow::Borrowed(buffer.put(format_args!(
                                " [Esc] Clear filter  [Tab] Pane  [?] Help  {quit} "
                            )))
                        }
                    } else if state.endpoints.is_empty() {
                        // Nothing loaded: the row keys have nothing to act on.
                        Cow::Borrowed(
                            " [a] Add  [Ctrl+V] Import  [,] Settings  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                        )
                    } else {
                        Cow::Borrowed(
                            " [→] Expand  [↑↓] Variant  [Ctrl+Enter/Ctrl+G] Connect  [,] Settings  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                        )
                    }
                }
                (crate::FocusedPane::Pane1, crate::Pane1Tab::Sniffer) => {
                    Cow::Borrowed(" [↑↓] Scroll  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ")
                }
                (crate::FocusedPane::Pane1, crate::Pane1Tab::Dns) => Cow::Borrowed(
                    " [↑↓/PgUp/PgDn] Move  [t] Test  [s] Apply  [Space] Enable  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                ),
                (crate::FocusedPane::Pane1, crate::Pane1Tab::Sources) => Cow::Borrowed(
                    " [a] Add  [A] Add DNS  [e] Edit  [d] Delete  [u] Update  [Space] Select  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                ),
                (crate::FocusedPane::Pane1, crate::Pane1Tab::Logs) => {
                    // The tab's own keys are the scroll keys (documented in its
                    // manual section); the hints name what else is live here.
                    Cow::Borrowed(
                        " [↑↓] Scroll  [c] Clear  [t] Targets  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                    )
                }
                (crate::FocusedPane::Pane2, _) => match state.pane2_tab {
                    crate::Pane2Tab::Metrics => Cow::Borrowed(
                        " [↑↓] Scroll  [Alt+↑↓] Resize  [1] Pane 1  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                    ),
                    crate::Pane2Tab::Details => Cow::Borrowed(
                        " [↑↓] Scroll  [F1] Compact  [1] Pane 1  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                    ),
                    crate::Pane2Tab::Tasks => Cow::Borrowed(
                        " [↑↓] Select  [d] Delete  [s] Stop  [r] Resume  [1] Pane 1  [Tab] Pane  [?] Help  [q/Ctrl+C] Quit ",
                    ),
                },
            }
        }
    }
}

/// The Settings popup's hint set (spec D9). Owned here so the modal's bottom
/// border and the app status bar can never advertise different keys.
pub(crate) fn settings_hints(state: &AppState) -> String {
    let crate::AppMode::Settings { mode } = &state.mode else {
        return String::new();
    };
    if state.settings_search.active {
        return " [type] Filter  [Enter] Apply  [Ctrl+U] Clear  [Esc] Cancel ".to_string();
    }
    let crate::SettingsMode::Split { focus, right } = mode;
    match focus {
        crate::SplitFocus::Tree => {
            " [↑↓] Navigate  [←] Collapse  [→] Fields  [/] Filter  [Enter] Open  [Esc] Close "
                .to_string()
        }
        crate::SplitFocus::Right => match right {
            // `Space/Enter` advance a selector, so the save key is named
            // explicitly and `Enter` keeps saving only on non-selector fields.
            crate::SplitRightPane::Form { .. } => {
                " [Tab/Shift+Tab] Field  [Space] Advance  [r] Default  [Ctrl+S] Save  [Ctrl+W] Sections  [Esc] Back "
                    .to_string()
            }
            crate::SplitRightPane::RoutingList { .. } => {
                // Read-only in the shipped table: the edit keys are dead, so
                // the hint must not advertise them (spec §3).
                if state.ruleset_mode() == leas_config::RulesetMode::Custom {
                    " [↑/↓] Nav  [a] Add  [e] Edit  [d] Delete  [Ctrl+↑↓] Reorder  [D]ataset  [C]ountry  [M]ode  [Ctrl+W] Sections  [Esc] Back "
                        .to_string()
                } else {
                    " [↑/↓] Nav  [D]ataset  [C]ountry  [M]ode  [Ctrl+W] Sections  [Esc] Back "
                        .to_string()
                }
            }
            crate::SplitRightPane::RoutingForm { .. } => {
                " [Enter] Save  [Ctrl+W] Sections  [Esc] Back ".to_string()
            }
        },
    }
}

/// The hint segments: double-space separated, trimmed, empties dropped.
fn hint_segments(text: &str) -> impl Iterator<Item = &str> {
    text.split("  ").map(str::trim).filter(|s| !s.is_empty())
}

/// Fit the hint segments into `budget` cells, dropping low-priority segments
/// from the LEFT so the right-most group (`Quit`) always survives.
///
/// Borrows the caller's text when everything fits (the common case), so the
/// status bar's per-frame call allocates nothing.
pub(crate) fn fit_hints(hints: &str, budget: usize) -> Cow<'_, str> {
    let total: usize = hint_segments(hints)
        .map(|s| crate::ui::textfit::width(s) + 2)
        .sum();
    if total <= budget {
        return Cow::Borrowed(hints);
    }
    // Only the truncating path allocates from here on.
    let segments: Vec<&str> = hint_segments(hints).collect();
    let mut kept_flags = vec![false; segments.len()];
    let mut used = 0;
    // Reserve the primary action first so narrow widths never trade Connect
    // for the trailing Help/Quit groups.
    for (i, seg) in segments.iter().enumerate() {
        if seg.contains("Connect") {
            let cost = crate::ui::textfit::width(seg) + 2;
            if used + cost <= budget {
                kept_flags[i] = true;
                used += cost;
            }
        }
    }
    for (i, seg) in segments.iter().enumerate().rev() {
        if kept_flags[i] {
            continue;
        }
        let cost = crate::ui::textfit::width(seg) + 2;
        if used + cost > budget {
            continue;
        }
        kept_flags[i] = true;
        used += cost;
    }
    let kept: Vec<&str> = segments
        .iter()
        .zip(kept_flags.iter())
        .filter(|(_, k)| **k)
        .map(|(s, _)| *s)
        .collect();
    let mut out = String::new();
    for (i, seg) in kept.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(seg);
    }
    Cow::Owned(out)
}

const fn status_bar_section_label(section: SettingsSection) -> &'static str {
    match section {
        SettingsSection::Gui => " Settings > GUI",
        SettingsSection::Inbound => " Settings > Inbound",
        SettingsSection::Dns => " Settings > DNS",
        SettingsSection::SystemProxy => " Settings > System Proxy",
        SettingsSection::Tun => " Settings > TUN",
        SettingsSection::Mux => " Settings > Mux",
        SettingsSection::SpeedTest => " Settings > Speed Test",
        SettingsSection::Logging => " Settings > Logging",
        SettingsSection::Routing => " Settings > Routing",
        SettingsSection::RouteProbes => " Settings > Route Probes",
        SettingsSection::Heartbeat => " Settings > Heartbeat",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen_line(width: u16, state: &AppState) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, 1)).expect("terminal");
        terminal
            .draw(|frame| render(frame, frame.area(), state))
            .expect("draw");
        let buffer = terminal.backend().buffer();
        (0..width)
            .map(|x| buffer[(x, 0)].symbol().to_string())
            .collect()
    }

    #[tokio::test]
    async fn narrow_profiles_keeps_connect_before_quit() {
        let state = crate::ops::profiles::test_support::test_state(vec![
            crate::ops::profiles::test_support::fake_row(1, "example.com", 1),
        ])
        .await;
        let line = screen_line(80, &state);
        assert!(line.contains("Connect"), "primary action dropped: {line:?}");
        assert!(line.contains("Quit"), "quit survived: {line:?}");
    }

    #[tokio::test]
    async fn disconnected_is_neutral_and_never_clipped_by_hints() {
        let state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let line = screen_line(120, &state);
        assert!(line.contains("○ Disconnected"), "full state word: {line:?}");
        assert!(!line.contains('…'), "no leading ellipsis: {line:?}");
    }

    /// The hint block is flush with the right edge at a narrow width, with the
    /// arrow-bearing Tasks hint set on screen (issue 077).
    #[tokio::test]
    async fn quit_is_the_last_cell_at_a_narrow_width() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.focused_pane = crate::FocusedPane::Pane2;
        state.pane2_tab = crate::Pane2Tab::Tasks;

        let line = screen_line(60, &state);
        let trimmed = line.trim_end();
        assert!(
            trimmed.ends_with("Quit"),
            "Quit must stay visible: {line:?}"
        );
        assert_eq!(
            crate::ui::textfit::width(trimmed),
            60,
            "the hint block must end on the last cell: {line:?}"
        );
    }

    /// 050: while the search field owns the keyboard `q` is typed text, so
    /// the hint block must advertise only `Ctrl+C` for quit.
    #[tokio::test]
    async fn search_focus_advertises_only_ctrl_c_for_quit() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.focused_pane = crate::FocusedPane::Pane1;
        state.pane1_tab = crate::Pane1Tab::Profiles;
        state.search_focused = true;

        let line = screen_line(200, &state);
        assert!(
            line.contains("[Ctrl+C] Quit"),
            "Ctrl+C must stay advertised: {line:?}"
        );
        assert!(
            !line.contains("[q/Ctrl+C]"),
            "`q` must not be advertised while the field is focused: {line:?}"
        );

        // Connected and connecting branches sit BEFORE the filtered branch,
        // so they need the same rule.
        state.connected = true;
        let line = screen_line(200, &state);
        assert!(
            line.contains("[Ctrl+C] Quit") && !line.contains("[q/Ctrl+C]"),
            "connected + focused search must not advertise `q`: {line:?}"
        );

        state.connected = false;
        state.connecting = true;
        let line = screen_line(200, &state);
        assert!(
            line.contains("[Ctrl+C] Quit") && !line.contains("[q/Ctrl+C]"),
            "connecting + focused search must not advertise `q`: {line:?}"
        );
    }

    /// A wide pane must not detach the hints: the fixed 104-space run used to
    /// clamp the padding, and the arrows made the byte count overshoot.
    #[tokio::test]
    async fn arrow_hints_reach_the_right_edge_on_a_wide_pane() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.focused_pane = crate::FocusedPane::Pane2;
        state.pane2_tab = crate::Pane2Tab::Tasks;

        let line = screen_line(300, &state);
        assert!(
            line.contains("[↑↓] Select"),
            "the arrows must survive: {line:?}"
        );
        assert_eq!(
            crate::ui::textfit::width(line.trim_end()),
            299,
            "the block must end on the last cell: {line:?}"
        );
    }
}
