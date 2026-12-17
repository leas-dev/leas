pub mod add_server;
pub mod details;
pub mod dns;
pub mod export;
pub mod filter;
pub mod logs;
pub mod metrics;
pub mod native_activity;
pub mod profiles;
pub mod settings;
pub mod sniffer;
pub mod sources;
pub mod status_bar;
pub mod tasks;
pub mod textfit;
pub mod theme;
pub mod widgets;
use crate::ops::job_scheduler::{self, TaskKind, TaskSpec};
use crate::state::ProfileReloadAction;
use crate::ui::theme::ThemeStyles;
use crate::{AppMode, AppState, ConfirmAction};
use crossterm::cursor::SetCursorStyle;
use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind,
};
use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use leas_config::subscription::subscription_url_split;
use leas_linkstate::{BatchTarget, LinkDomain, State, StateMask};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Padding, Paragraph};
use ratatui::{Frame, Terminal};
use std::io;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tui_popup::{KnownSizeWrapper, Popup};

/// A stack buffer for `format_args!` on a render path.
///
/// `format!` allocates a `String` per call; a frame formats the same short
/// numbers and labels dozens of times (details fields, geometry labels, status
/// bar counters), so every one of those is churn the frame does not need. A
/// value longer than `N` is truncated at the `io::Write` boundary, which cannot
/// split a UTF-8 character (the writer refuses the whole partial write).
pub(crate) struct FmtBuf<const N: usize>([u8; N]);

impl<const N: usize> Default for FmtBuf<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> FmtBuf<N> {
    /// Write `args` and return the text. A value longer than `N` is TRUNCATED
    /// at a character boundary, never dropped: a field whose content outgrew
    /// its buffer must still show its prefix, not disappear.
    pub(crate) fn put(&mut self, args: std::fmt::Arguments<'_>) -> &str {
        use std::io::Write as _;
        let mut writer = &mut self.0[..];
        // A full buffer ends the formatter with `WriteZero`, having written
        // the prefix; the count is all that matters.
        let _ = writer.write_fmt(args);
        let written = N - writer.len();
        match std::str::from_utf8(&self.0[..written]) {
            Ok(text) => text,
            // The cut landed inside a multi-byte character: keep the valid head.
            Err(error) => std::str::from_utf8(&self.0[..error.valid_up_to()]).unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod fmt_buf_tests {
    use super::FmtBuf;

    #[test]
    fn a_value_that_fits_is_written_whole() {
        let mut buf = FmtBuf::<16>::default();
        assert_eq!(buf.put(format_args!("{}-{}", 12, "ms")), "12-ms");
    }

    #[test]
    fn an_overlong_value_truncates_instead_of_vanishing() {
        let mut buf = FmtBuf::<8>::default();
        assert_eq!(buf.put(format_args!("{}-{}", 123_456, "ms")), "123456-m");
    }

    #[test]
    fn a_cut_inside_a_multibyte_char_keeps_the_valid_prefix() {
        let mut buf = FmtBuf::<5>::default();
        // "aaaa" + a 2-byte `é` cannot fit; the half character is dropped.
        assert_eq!(buf.put(format_args!("aaaaé")), "aaaa");
    }
}

pub fn render_confirmation_overlay(
    frame: &mut Frame,
    area: Rect,
    text: &str,
    theme: &opaline::Theme,
) {
    use unicode_width::UnicodeWidthStr;
    let width = text.width() as u16 + 2;
    let height = 3u16;

    if area.width < width + 2 || area.height < height + 2 {
        return;
    }

    let para = Paragraph::new(text.to_string())
        .style(ThemeStyles::container_title(theme))
        .alignment(Alignment::Center);
    let sized = KnownSizeWrapper::new(para, width as usize, height as usize);
    let popup = Popup::new(sized)
        .title(" Confirm ")
        .border_set(ratatui::symbols::border::ROUNDED)
        .border_style(ThemeStyles::error(theme))
        .style(ThemeStyles::dialog(theme));
    frame.render_widget(popup, area);
}

/// The single owner of confirmation text: every `ConfirmAction` variant's
/// prompt, and the only place a confirmation is drawn.
///
/// It used to be three owners — this one (5 variants), a block inside the Logs
/// pane renderer, and a block inside the profiles renderer. A Logs `Del` is
/// raised while the profiles pane is also rendering, so two of them drew the
/// SAME confirmation twice, offset, with different wording ("Purge logs
/// database?" and "Purge entire log database?"). Keeping the text here means a
/// new variant cannot silently render nothing, and no render path can draw a
/// second copy.
pub fn render_any_confirmation(frame: &mut Frame, area: Rect, state: &AppState) {
    let theme = state.theme();
    let Some(text) = confirmation_text(state) else {
        return;
    };
    render_confirmation_overlay(frame, area, &text, theme);
}

/// The prompt for the active confirmation, or `None` when none is pending.
///
/// Split out from the draw so the text is testable without a terminal, and so
/// every variant must be covered here rather than silently rendering nothing.
#[must_use]
pub fn confirmation_text(state: &AppState) -> Option<String> {
    let text = match &state.confirmation {
        Some(crate::ConfirmAction::Quit) => " Quit? (y/N) ".to_string(),
        Some(crate::ConfirmAction::ClearStats) => " Clear all stats? (y/N) ".to_string(),
        Some(crate::ConfirmAction::DiscardSettings) => {
            " Discard unsaved settings? (y/N) ".to_string()
        }
        Some(crate::ConfirmAction::ClearLogs) => " Clear logs? (y/N) ".to_string(),
        Some(crate::ConfirmAction::PurgeLogsDatabase) => " Purge logs database? (y/N) ".to_string(),
        Some(crate::ConfirmAction::DeleteProfile(id)) => {
            // The prompt names the endpoint being deleted, so a mistyped `y`
            // is checkable against the row that was selected.
            let name = state
                .endpoints
                .iter()
                .find(|r| r.endpoint.id.get() == *id)
                .map_or_default(|r| {
                    format!(
                        "{}:{}",
                        r.endpoint.display_host(&r.resolved_ips),
                        r.endpoint.port
                    )
                });
            format!(" Delete \"{name}\"? (y/N) ")
        }
        Some(crate::ConfirmAction::DeleteProfiles(ids)) => {
            format!(" Delete {} profiles? (y/N) ", ids.len())
        }
        Some(crate::ConfirmAction::DeleteGroup(_)) => " Delete group? (y/N) ".to_string(),
        Some(crate::ConfirmAction::DeleteDnsSource(_)) => " Delete DNS source? (y/N) ".to_string(),
        Some(crate::ConfirmAction::ClearGroup(group_id)) => {
            let group_name = state
                .groups
                .iter()
                .find(|g| g.id == *group_id)
                .and_then(|g| g.name.as_deref())
                .unwrap_or("unknown");
            format!(" Clear all profiles in \"{group_name}\"? (y/N) ")
        }
        None => return None,
    };
    Some(text)
}
// ── Entry point ───────────────────────────────────────────────────────

pub async fn run(state: &mut AppState) -> anyhow::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    execute!(terminal.backend_mut(), EnableMouseCapture)?;
    let ts = terminal.size().unwrap_or_default();
    state.actions_compact = ts.height < 20;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Event>(64);
    // Terminal input runs on the blocking pool, and `Runtime::drop` (in `main`)
    // waits for in-flight blocking work — a bare `event::read()` parks until the
    // next keypress, which is why quitting used to leave the process alive with
    // the runtime waiting on a reader nobody would ever feed again. Poll in
    // slices and exit on the shutdown flag instead.
    let reader_shutdown = state.shutdown_token.clone();

    // The country drain: one owner for every `(endpoint, address, country)`
    // write the enrichment fan-out produces. Without it each row opened its own
    // transaction inside the resolution task (T7).
    crate::ops::enrich::spawn_geo_drain(state.db.clone(), state.shutdown_token.clone());

    // PSL-version guard (db-rewamp D2): the DNS-name split, and therefore every
    // endpoint's identity, is a function of the `psl2` Public Suffix List the
    // build embedded. A `cargo update` that moves it can re-key or reject hosts
    // with no code change, so a mismatch is surfaced (re-import) rather than
    // allowed to shift silently.
    let psl = leas_config::domain::psl_version();
    match state.db.meta_get("psl_version").await {
        Ok(Some(stored)) if stored != psl => {
            state.log_trace(
                "warn",
                "tui::state",
                &format!(
                    "public-suffix list changed ({stored} -> {psl}); stored endpoint \
                     identities may be stale — re-import the feed"
                ),
            );
        }
        Ok(_) => {
            if let Err(e) = state.db.meta_set("psl_version", psl).await {
                tracing::warn!(target: "tui::state", "psl_version stamp failed: {e}");
            }
        }
        Err(e) => tracing::warn!(target: "tui::state", "psl_version read failed: {e}"),
    }

    tokio::task::spawn_blocking(move || {
        /// Idle poll slice: the quit path waits at most this long for the reader.
        const IDLE_POLL: Duration = Duration::from_millis(200);
        loop {
            match event::poll(IDLE_POLL) {
                Ok(true) => match event::read() {
                    Ok(ev) => {
                        if tx.blocking_send(ev).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                },
                // Idle slice elapsed: the only chance to notice the quit.
                Ok(false) => {
                    if reader_shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });
    // The startup envelope is logged once the first page has landed: it names
    // the loaded page size, which is zero while the tab is still loading.
    let mut envelope_logged = false;
    let refresh_interval = *state.config.gui.refresh_interval_secs;
    let mut last_tick = std::time::Instant::now();
    // Set when a Resize event is drained; forces the next loop iteration to redraw.
    let mut resize_seen = false;
    // Set when any other event was handled; renders input changes promptly.
    let mut events_seen = false;

    // (channels already created in AppState::new)

    // Initial logs no longer loaded here — deferred to first Logs tab access (lazy loading).
    // Draw the first frame now; the gate below would otherwise wait a full
    // refresh_interval before anything appears on screen.
    state.term_height.set(ts.height);
    terminal.draw(|f| render(f, &*state))?;
    while !state.should_quit {
        // Process up to N events per frame to prevent input lag under held keys
        const MAX_EVENTS_PER_FRAME: usize = 100;
        for i in 0..MAX_EVENTS_PER_FRAME {
            match rx.try_recv() {
                Ok(ev) => {
                    if matches!(&ev, Event::Resize(_, _)) {
                        // Process resize immediately — keep draining for more
                        resize_seen = true;
                        handle_event(&ev, state).await;
                        continue;
                    }
                    handle_event(&ev, state).await;
                    // Non-resize: stop after this event so the events_seen draw fires promptly
                    events_seen = true;
                    if i < MAX_EVENTS_PER_FRAME - 1 {
                        continue;
                    }
                    break;
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    state.should_quit = true;
                    break;
                }
            }
        }

        // Process core process events (connect/disconnect/error). When any
        // event was handled, mark the frame dirty so async state changes
        // (ping results, connect/disconnect, stats, logs, batch progress)
        // render immediately instead of waiting for the idle refresh cadence.
        if state.poll_core_events().await {
            events_seen = true;
        }

        // Refetch the Profiles page when something invalidated it, or when the
        // debounced search deadline fired. External invalidations win
        // immediately and cancel a pending search deadline inside
        // `profile_reload_action`; one reload per tick at most.
        let reload_action = state.profile_reload_action(std::time::Instant::now());
        if matches!(
            reload_action,
            ProfileReloadAction::Immediate | ProfileReloadAction::Debounced
        ) {
            state.filter_cache_valid.set(true);
            crate::ops::profiles::reload_profiles_preserving_selection(state).await;
            events_seen = true;
        }

        // Refresh the aggregate cache when the filter scope changed or a job
        // finished, but not while a debounced search is still pending. A filter
        // change is a key comparison (cheap, per tick); a job event sets the
        // dirty flag in `handle_terminal`.
        let key = state.aggregate_key();
        let scope_changed = state.aggregates.as_ref().is_none_or(|a| a.key != key);
        if state.search_reload_due.is_none()
            && (scope_changed || state.aggregates_dirty.replace(false))
        {
            state.refresh_aggregates().await;
        }

        // Drain the job queue. A task enqueued by the UI (the menu) starts here,
        // and so does the next head after a terminal event — `poll_core_events`
        // just cleared the running task's meters. The drain is a no-op when
        // nothing is running, the queue is empty, or the scheduler is paused.
        crate::ops::job_scheduler::drain(state).await;

        // Lazy-load initial logs on first Logs tab access
        if !state.logs_loaded && matches!(state.pane1_tab, crate::Pane1Tab::Logs) {
            state.load_initial_logs().await;
            state.logs_loaded = true;
        }

        // Progressive log loading: one batch per frame for Home key
        if state.log_seek_home {
            crate::ui::logs::try_load_older(state).await;
            if !state.log_has_older {
                let filtered = crate::ui::logs::count_filtered(state);
                state.log_scroll = filtered.saturating_sub(1);
                state.log_seek_home = false;
            }
        }

        if matches!(state.pane1_tab, crate::Pane1Tab::Logs) && state.log_scroll == 0 {
            let now = std::time::Instant::now();
            if now.duration_since(state.last_heed_poll) >= std::time::Duration::from_millis(100) {
                state.last_heed_poll = now;
                crate::ui::logs::poll_new_logs(state).await;
            }
        }

        let ts = terminal.size().unwrap_or_default();
        state.term_height.set(ts.height);
        // Draw when events were handled (input stays responsive), when a resize was
        // seen (immediate redraw), or at the refresh cadence while idle (default 5s —
        // previously the draw ran every 16ms frame at 60fps).
        if !envelope_logged && !state.endpoints.is_empty() {
            crate::ops::ping::log_startup_envelope(state);
            envelope_logged = true;
        }
        if resize_seen || events_seen || last_tick.elapsed() >= refresh_interval {
            last_tick = std::time::Instant::now();
            resize_seen = false;
            events_seen = false;
            terminal.draw(|f| render(f, &*state))?;
        }
        // Keep the cheap 16ms wakeup so events are serviced promptly.
        tokio::time::sleep(Duration::from_millis(16)).await;
    }
    // Signal background tasks to stop and disconnect core. `disconnect()`
    // stores its bounded teardown waiter in `core_task_handle`; await it here
    // (bounded, UI thread idle at exit) so the native core's graceful
    // shutdown — `server.shutdown()`, the `Disconnected` event — runs before
    // the process leaves the alternate screen. Unbounded wait would hang a
    // wedged core, so the 3 s cap aborts instead.
    state.disconnect();
    if let Some(handle) = state.core_task_handle.take() {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
    }
    // Stops the background loops, INCLUDING the blocking heed log writer — the
    // tokio runtime drop in `main` waits for in-flight `spawn_blocking` work, so
    // a writer that never noticed shutdown would hang the process at exit.
    state.shutdown_token.store(true, Ordering::Relaxed);

    // Persist anything still staged (ping results, scheduler transitions)
    // before the runtime goes away.
    if let Err(e) = state.link_stage.flush().await {
        tracing::warn!(target: "tui::ui", "final link flush failed: {e}");
    }

    // A batch that was still running when the user quit never reaches its own
    // `batch summary` line (the runtime drop cancels the task), which is how
    // the 2026-09-16 run left 31k persisted results with no record of the run
    // in the log — and the per-class histograms only the summary carries were
    // lost with it. The handle published at batch start is reachable here, so
    // the interrupted run reports the SAME line a completed run writes, plus
    // what has settled and what is still in flight. The meters alone cannot:
    // they are a live view, not a record, so the fallback names only what is
    // known without the handle.
    if let Some(meters) = &state.batch_progress {
        if let Some(shared) = state
            .batch
            .as_ref()
            .and_then(|slot| slot.get())
            .and_then(std::sync::Weak::upgrade)
        {
            tracing::info!(
                target: "tui::ops::ping",
                "{}",
                crate::ops::ping::interrupted_summary_line(&shared),
            );
        } else {
            let (main_done, main_total) = (
                meters.main.done.load(Ordering::Relaxed),
                meters.main.total.load(Ordering::Relaxed),
            );
            tracing::info!(
                target: "tui::ops::ping",
                "batch interrupted at quit: test {main_done}/{main_total} probe(s) reported, no batch summary; staged writes flushed, {} left staged",
                state.link_stage.staged_len(),
            );
        }
    }

    // The job queue is in-memory (spec D34): quitting cancels the running task
    // and discards the queue, logging each queued task that never ran so the
    // loss is visible rather than silent.
    crate::ops::job_scheduler::discard_queue_on_quit(state);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), DisableMouseCapture)?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;

    Ok(())
}

// ── Event handling ────────────────────────────────────────────────────

async fn handle_event(ev: &Event, state: &mut AppState) {
    match ev {
        // Only a key-DOWN is an action. A Windows console delivers a key-up
        // record for every keypress and crossterm maps it to
        // `KeyEventKind::Release` (`event/sys/windows/parse.rs`), so acting on
        // every `Event::Key` applied each press twice there — and doubled every
        // pasted character too, since the terminal injects a paste as key
        // records. Unix terminals report only `Press`, which is why the defect
        // was Windows-only.
        Event::Key(key) if key.kind == KeyEventKind::Press => handle_key(key, state).await,
        Event::Mouse(mouse) => handle_mouse(mouse, state).await,
        _ => {}
    }
}

async fn handle_mouse(mouse: &MouseEvent, state: &mut AppState) {
    match mouse.kind {
        MouseEventKind::ScrollUp => {
            let key = KeyEvent::new(KeyCode::Up, KeyModifiers::NONE);
            handle_key(&key, state).await;
        }
        MouseEventKind::ScrollDown => {
            let key = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
            handle_key(&key, state).await;
        }
        MouseEventKind::ScrollLeft => {
            let key = KeyEvent::new(KeyCode::Left, KeyModifiers::NONE);
            handle_key(&key, state).await;
        }
        MouseEventKind::ScrollRight => {
            let key = KeyEvent::new(KeyCode::Right, KeyModifiers::NONE);
            handle_key(&key, state).await;
        }
        _ => {}
    }
}

/// Route a `Ctrl+V` to whichever text field currently owns the keystroke.
///
/// Returns `false` when the focused surface takes no pasted text, so the key
/// falls through to its own dispatch.
fn paste_into_focused_field(state: &mut AppState) -> bool {
    // Import screen: the pasted payload is the share URL(s).
    if matches!(state.mode, crate::AppMode::ImportUrl { .. }) {
        return import_clipboard_payload(state);
    }

    // Profiles search: paste the lookup term into the focused query field.
    if state.search_focused {
        let Some(payload) = crate::ops::clipboard::get_text().ok() else {
            return true;
        };
        let trimmed = payload.trim();
        if !trimmed.is_empty() {
            state.begin_profile_scope_change();
            state.search_query.push_str(trimmed);
            state.arm_search_debounce();
        }
        return true;
    }

    // Settings split: paste into the focused field's value.
    if let crate::AppMode::Settings {
        mode: crate::SettingsMode::Split { right, .. },
    } = &mut state.mode
    {
        // A selector and a boolean have no free text, so the payload is
        // dropped rather than overwriting a choice the user made with Space.
        let (fields, focus_index) = match right {
            crate::SplitRightPane::Form {
                section,
                fields,
                focus_index,
                ..
            } => {
                if !settings::field_accepts_paste(*section, *focus_index) {
                    return true;
                }
                (fields, *focus_index)
            }
            // The routing-rule and subscription-group forms declare no field
            // types; every one of their fields is free text.
            crate::SplitRightPane::RoutingForm {
                fields,
                focus_index,
                ..
            } => (fields, *focus_index),
            crate::SplitRightPane::RoutingList { .. } => return false,
        };
        if focus_index >= fields.len() {
            return true;
        }
        let Some(payload) = crate::ops::clipboard::get_text().ok() else {
            return true;
        };
        let (_, val) = &mut fields[focus_index];
        val.push_str(&payload);
        return true;
    }

    // The Sources tab's group form: every field is free text.
    if let crate::AppMode::GroupForm {
        fields,
        focus_index,
        ..
    } = &mut state.mode
    {
        if *focus_index >= fields.len() {
            return true;
        }
        let Some(payload) = crate::ops::clipboard::get_text().ok() else {
            return true;
        };
        let (_, val) = &mut fields[*focus_index];
        val.push_str(&payload);
        return true;
    }

    // Profiles list: paste opens the import screen (the historical door).
    if state.profiles_active() {
        return import_clipboard_payload(state);
    }

    false
}

/// Paste the clipboard into the import screen, or into batch import when the
/// payload holds more than one share URL. Returns `true` — the key is consumed
/// either way, since the user asked for a paste and the screen must not also
/// receive a literal `v`.
fn import_clipboard_payload(state: &mut AppState) -> bool {
    let Ok(clipboard_text) = crate::ops::clipboard::get_text() else {
        return true;
    };
    let urls = subscription_url_split(&clipboard_text);
    match urls.len() {
        0 => {
            state.mode = crate::AppMode::ImportUrl {
                input: clipboard_text,
                error: Some("No valid share URLs found".into()),
            };
        }
        1 => {
            state.mode = crate::AppMode::ImportUrl {
                input: clipboard_text,
                error: None,
            };
        }
        _ => state.start_batch_import(&urls),
    }
    true
}
/// Last scrollable Details offset: the last full page, not the last line.
/// The renderer publishes both numbers each frame, so this is the bound the
/// pane can actually show.
const fn details_max_scroll(state: &AppState) -> usize {
    state
        .details_total_lines
        .get()
        .saturating_sub(state.details_viewport_rows.get())
}

/// Store a Details offset, clamped to the published bound. Clamping on write
/// is what keeps `↑` alive after `End` or an overscroll: the renderer only
/// clamps its own copy, so an unclamped state stalls every up-key.
fn set_details_scroll(state: &mut AppState, offset: usize) {
    state.details_scroll = offset.min(details_max_scroll(state));
}

fn leave_search_field(state: &mut AppState, clear: bool) {
    state.search_focused = false;
    if clear {
        state.search_reload_due = None;
        state.begin_profile_scope_change();
        state.search_query.clear();
        state.filter_cache_valid.set(false);
    } else {
        state.flush_search_debounce();
    }
    let _ = execute!(std::io::stdout(), SetCursorStyle::DefaultUserShape);
}

async fn handle_key(key: &KeyEvent, state: &mut AppState) {
    // Delete confirmation: only y/n/esc — check before mode dispatch so
    // confirmation is handled even when inside a sub-mode like settings.

    // Some Windows consoles deliver a Ctrl chord as a bare control character
    // (`\x01`..`\x1A`) with NO `CONTROL` modifier instead of a `Char` + `CTRL`
    // record — crossterm's Windows parser resolves that to `KeyCode::Char('\x05')`
    // and drops the modifier (`event/sys/windows/parse.rs`). Every Ctrl chord in
    // leas then arrives as an unknown character and does nothing, which is why
    // `Ctrl+E` (export) shows no popup there. The Unix parser never produces
    // these (`event/sys/unix/parse.rs` already maps `\x01`..`\x1A` to
    // `Char(letter) + CONTROL`), so normalizing here cannot mask a real key.
    let norm_key = if let KeyCode::Char(c) = key.code
        // Matched on the `char`, never through `as u8`: the cast truncates, so
        // `'\u{101}'` would alias onto 0x01 and silently become Ctrl+A.
        && matches!(c, '\x01'..='\x1a')
        && !key.modifiers.contains(KeyModifiers::CONTROL)
    {
        let mut norm_key = *key;
        norm_key.code = KeyCode::Char((b'a' + (c as u32 - 1) as u8) as char);
        norm_key.modifiers |= KeyModifiers::CONTROL;
        norm_key
    } else {
        *key
    };
    let key = &norm_key;

    // `Ctrl+C` is the documented quit gesture on every screen, so it is
    // handled once here — before mode dispatch and before the search text arm.
    // Left to each mode's handler, a focused text field typed the chord into
    // its buffer and both documented quit gestures died there. A confirmation
    // stays modal: it takes `y`/`n`/`Esc` and ignores the chord.
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        if state.confirmation.is_none() {
            if state.connected {
                state.confirmation = Some(ConfirmAction::Quit);
            } else {
                state.should_quit = true;
            }
        }
        return;
    }

    if state.confirmation.is_none()
        && matches!(state.mode, crate::AppMode::FilterPopup { .. })
        && key.code == KeyCode::Char('?')
        && !key.modifiers.contains(KeyModifiers::CONTROL)
    {
        state.previous_mode = Some(Box::new(state.mode.clone()));
        state.help_scroll = 0;
        state.mode = crate::AppMode::Help;
        return;
    }
    if state.confirmation.is_none() && matches!(state.mode, crate::AppMode::FilterPopup { .. }) {
        filter::handle_key(key, state).await;
        return;
    }

    if state.confirmation.is_some() {
        match key.code {
            KeyCode::Char('y') | KeyCode::Enter => match state.confirmation.take() {
                Some(ConfirmAction::DeleteProfile(id)) => state.delete_profile(id).await,
                Some(ConfirmAction::DeleteGroup(id)) => state.delete_group(&id).await,
                Some(ConfirmAction::DeleteDnsSource(id)) => {
                    crate::ops::dns::delete_source(state, &id).await;
                }
                Some(ConfirmAction::DeleteProfiles(ids)) => {
                    for id in &ids {
                        state.delete_profile(*id).await;
                    }
                    state.multi_select.clear();
                }
                Some(ConfirmAction::ClearGroup(id)) => state.clear_group(&id).await,
                Some(ConfirmAction::Quit) => {
                    state.disconnect();
                    state.should_quit = true;
                }
                Some(ConfirmAction::ClearLogs) => state.clear_logs(),
                Some(ConfirmAction::PurgeLogsDatabase) => state.purge_logs_database(),
                Some(ConfirmAction::ClearStats) => state.clear_all_stats().await,
                Some(ConfirmAction::DiscardSettings) => {
                    state.settings_form_snapshot = None;
                    state.mode = AppMode::List;
                }
                None => {}
            },
            KeyCode::Char('n' | 'N' | 'q' | 'Q') | KeyCode::Esc => {
                state.confirmation = None;
            }
            _ => {}
        }
        return;
    }
    // Paste. crossterm's Windows backend has no bracketed-paste path at all
    // (`event/sys/windows/parse.rs` never emits `Event::Paste`), so `Ctrl+V`
    // is the only paste door there and it must read the clipboard itself.
    // Routed here, before mode dispatch, so it reaches the subscription form's
    // URL field as well as the Profiles import screen — gating it to the
    // Profiles tab is what forced typing the URL by hand.
    if key.code == KeyCode::Char('v')
        && key.modifiers.contains(KeyModifiers::CONTROL)
        && paste_into_focused_field(state)
    {
        return;
    }

    // F1 toggles actions panel compact/full — works across all modes
    if matches!(key.code, KeyCode::F(1)) {
        let collapsed = state.pane2_height == 0
            && !matches!(state.pane1_tab, crate::Pane1Tab::Profiles)
            && matches!(state.pane2_tab, crate::Pane2Tab::Details);
        if state.actions_compact {
            state.actions_compact = false;
            if collapsed {
                state.pane2_height = crate::AppState::PANE2_DEFAULT_ROWS;
            }
        } else if collapsed {
            state.pane2_height = crate::AppState::PANE2_DEFAULT_ROWS;
        } else {
            state.actions_compact = true;
        }
        return;
    }

    // Settings mode: route to settings handler
    if matches!(&state.mode, crate::AppMode::Settings { .. }) {
        settings::handle_key(state, key).await;
        return;
    }

    // BatchImport: route all keys to batch import handler
    if matches!(&state.mode, crate::AppMode::BatchImport { .. }) {
        add_server::handle_batch_import_key(state, key).await;
        return;
    }

    // Group form (Sources tab): route all keys to its own handler.
    if matches!(&state.mode, crate::AppMode::GroupForm { .. }) {
        sources::handle_group_form_key(state, key).await;
        return;
    }

    // Form mode: route all keys to add_server handler (except SpeedTestMenu,
    // BatchImport, TargetPicker)
    if !matches!(state.mode, crate::AppMode::List)
        && !matches!(&state.mode, crate::AppMode::Help)
        && !matches!(
            &state.mode,
            crate::AppMode::SpeedTestMenu { .. }
                | crate::AppMode::ExportScope { .. }
                | crate::AppMode::ExportDestination { .. }
                | crate::AppMode::ExportPath { .. }
                | crate::AppMode::BatchImport { .. }
                | crate::AppMode::TargetPicker { .. }
        )
    {
        add_server::handle_key(state, key).await;
        return;
    }

    // Search mode captures printable input. `Ctrl` chords are not text:
    // the global handler above owns `Ctrl+C`, `Ctrl+U` clears, and every
    // other chord stays dead here rather than being typed as its bare letter.
    if state.search_focused {
        match key.code {
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                state.begin_profile_scope_change();
                state.search_query.clear();
                state.arm_search_debounce();
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                state.begin_profile_scope_change();
                state.search_query.push(c);
                state.arm_search_debounce();
            }
            KeyCode::Backspace => {
                state.begin_profile_scope_change();
                state.search_query.pop();
                state.arm_search_debounce();
            }
            KeyCode::Enter => leave_search_field(state, false),
            KeyCode::Esc => leave_search_field(state, true),
            _ => {}
        }
        return;
    }

    // Export popup mode
    if matches!(
        &state.mode,
        crate::AppMode::ExportScope { .. }
            | crate::AppMode::ExportDestination { .. }
            | crate::AppMode::ExportPath { .. }
    ) {
        export::handle_key(key, state).await;
        return;
    }

    // Speed test menu mode: one inline target block plus the action list.
    if matches!(&state.mode, crate::AppMode::SpeedTestMenu { .. }) {
        let selected = match &state.mode {
            crate::AppMode::SpeedTestMenu { selected } => *selected,
            _ => 0,
        };
        let item = SPEED_TEST_MENU_ITEMS.get(selected);
        match key.code {
            KeyCode::Up => {
                if let crate::AppMode::SpeedTestMenu { ref mut selected } = state.mode {
                    *selected = selectable_step(SPEED_TEST_MENU_ITEMS, *selected, -1);
                }
            }
            KeyCode::Down => {
                if let crate::AppMode::SpeedTestMenu { ref mut selected } = state.mode {
                    *selected = selectable_step(SPEED_TEST_MENU_ITEMS, *selected, 1);
                }
            }
            KeyCode::Left | KeyCode::Right if matches!(item, Some(SpeedTestMenuItem::Domain)) => {
                let target = current_batch_target(state);
                let left = key.code == KeyCode::Left;
                let next = match (target.domain(), left) {
                    (LinkDomain::Active, true) | (LinkDomain::Purgatory, false) => LinkDomain::All,
                    (LinkDomain::Purgatory, true) | (LinkDomain::All, false) => LinkDomain::Active,
                    (LinkDomain::All, true) | (LinkDomain::Active, false) => LinkDomain::Purgatory,
                };
                store_batch_target(state, BatchTarget::DEFAULT);
                store_batch_target(
                    state,
                    BatchTarget::new(next, target.states()).unwrap_or(target),
                );
            }
            KeyCode::Char(' ') => match item {
                Some(SpeedTestMenuItem::Domain) => {
                    let target = current_batch_target(state);
                    let next = match target.domain() {
                        LinkDomain::Active => LinkDomain::Purgatory,
                        LinkDomain::Purgatory => LinkDomain::All,
                        LinkDomain::All => LinkDomain::Active,
                    };
                    store_batch_target(
                        state,
                        BatchTarget::new(next, target.states()).unwrap_or(target),
                    );
                }
                Some(SpeedTestMenuItem::State(kind)) => {
                    let target = current_batch_target(state);
                    let bit = kind.mask();
                    let mut states = target.states();
                    states = if states.contains(bit) {
                        states & !bit
                    } else {
                        states | bit
                    };
                    if !states.is_empty() {
                        store_batch_target(
                            state,
                            BatchTarget::new(target.domain(), states).unwrap_or(target),
                        );
                    }
                }
                _ => {}
            },
            KeyCode::Enter => {
                let Some(SpeedTestMenuItem::Action(label)) = item else {
                    return;
                };
                state.mode = crate::AppMode::List;
                dispatch_menu_action(state, label).await;
            }
            KeyCode::Char('s') => {
                if let Err(error) = state.config.save() {
                    state.log_trace("error", "tui::ui", &format!("target save: {error}"));
                }
            }
            KeyCode::Char('r') => store_batch_target(state, BatchTarget::DEFAULT),
            KeyCode::Esc => state.mode = crate::AppMode::List,
            KeyCode::Char('?') => {
                state.previous_mode = Some(Box::new(state.mode.clone()));
                state.help_scroll = 0;
                state.mode = crate::AppMode::Help;
            }
            _ => {}
        }
        return;
    }

    // Sniffer tab: the host table's scroll keys (mirrors Native Activity).
    if matches!(state.pane1_tab, crate::Pane1Tab::Sniffer)
        && matches!(state.focused_pane, crate::FocusedPane::Pane1)
        && matches!(state.mode, crate::AppMode::List)
    {
        let is_sniffer_key = matches!(
            key.code,
            KeyCode::Up
                | KeyCode::Down
                | KeyCode::PageUp
                | KeyCode::PageDown
                | KeyCode::Home
                | KeyCode::End
        ) && !key.modifiers.contains(KeyModifiers::CONTROL);
        if is_sniffer_key {
            sniffer::handle_key(state, key);
            return;
        }
    }

    // Logs tab: route logs-specific keys (scroll, filter, copy, selection)
    if matches!(state.pane1_tab, crate::Pane1Tab::Logs)
        && matches!(state.focused_pane, crate::FocusedPane::Pane1)
        && matches!(state.mode, crate::AppMode::List)
    {
        let is_logs_key = matches!(
            key.code,
            KeyCode::Up
                | KeyCode::Down
                | KeyCode::PageUp
                | KeyCode::PageDown
                | KeyCode::Home
                | KeyCode::End
                | KeyCode::Delete
                | KeyCode::Esc
                | KeyCode::Char('c' | 'd' | 't' | 'T' | 'y' | 'Y')
        ) && !key.modifiers.contains(KeyModifiers::CONTROL);
        if is_logs_key {
            logs::handle_key(state, key).await;
            return;
        }
        // else: fall through to main handler for quit/tab/help/etc.
    }

    // Sources tab: the group table's own keys (spec §1). Tab-scoped like the
    // sniffer's, so `a`/`e`/`d`/`u` do not collide with the Profiles tab.
    if matches!(state.pane1_tab, crate::Pane1Tab::Sources)
        && matches!(state.focused_pane, crate::FocusedPane::Pane1)
        && matches!(state.mode, crate::AppMode::List)
    {
        let is_sources_key = matches!(
            key.code,
            KeyCode::Up
                | KeyCode::Down
                | KeyCode::Char('a' | 'e' | 'd' | 'u' | 'A' | 'E' | 'D' | 'U' | ' ')
        ) && !key.modifiers.contains(KeyModifiers::CONTROL);
        if is_sources_key {
            crate::ui::sources::handle_key(state, key);
            return;
        }
        // else: fall through to main handler for quit/tab/help/etc.
    }

    // NativeActivity tab: route scroll keys to the screen handler
    if matches!(state.pane2_tab, crate::Pane2Tab::Metrics)
        && matches!(state.focused_pane, crate::FocusedPane::Pane2)
        && matches!(state.mode, crate::AppMode::List)
    {
        let is_native_activity_key = matches!(
            key.code,
            KeyCode::Up
                | KeyCode::Down
                | KeyCode::PageUp
                | KeyCode::PageDown
                | KeyCode::Home
                | KeyCode::End
        ) && !key.modifiers.contains(KeyModifiers::CONTROL)
            // `Alt+↑/↓` resizes pane 2 (`Alt+Up`/`Alt+Down` below); without this
            // the arm swallows the chord and the resize never fires (spec D26).
            && !key.modifiers.contains(KeyModifiers::ALT);
        if is_native_activity_key {
            native_activity::handle_key(state, key);
            return;
        }
        // else: fall through to main handler for quit/tab/help/etc.
    }

    // Sources tab: the group table's own keys (spec §1). Tab-scoped like the
    // sniffer's, so `a`/`e`/`d`/`u` do not collide with the Profiles tab.
    if matches!(state.pane1_tab, crate::Pane1Tab::Sources)
        && matches!(state.focused_pane, crate::FocusedPane::Pane1)
        && matches!(state.mode, crate::AppMode::List)
    {
        let is_sources_key = matches!(
            key.code,
            KeyCode::Up
                | KeyCode::Down
                | KeyCode::Char('a' | 'e' | 'd' | 'u' | 'A' | 'E' | 'D' | 'U' | ' ')
        ) && !key.modifiers.contains(KeyModifiers::CONTROL);
        if is_sources_key {
            crate::ui::sources::handle_key(state, key);
            return;
        }
        // else: fall through to main handler for quit/tab/help/etc.
    }

    // Details tab: the facts column scrolls with its OWN offset (spec D25) —
    // not the native ring's module-global `SCROLL`.
    if matches!(state.pane2_tab, crate::Pane2Tab::Details)
        && matches!(state.focused_pane, crate::FocusedPane::Pane2)
        && matches!(state.mode, crate::AppMode::List)
    {
        let page = 5usize;
        match key.code {
            KeyCode::Up
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                let offset = state.details_scroll.saturating_sub(1);
                set_details_scroll(state, offset);
                return;
            }
            KeyCode::Down
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                let offset = state.details_scroll.saturating_add(1);
                set_details_scroll(state, offset);
                return;
            }
            KeyCode::PageUp if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                let offset = state.details_scroll.saturating_sub(page);
                set_details_scroll(state, offset);
                return;
            }
            KeyCode::PageDown if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                let offset = state.details_scroll.saturating_add(page);
                set_details_scroll(state, offset);
                return;
            }
            KeyCode::Home if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                state.details_scroll = 0;
                return;
            }
            KeyCode::End if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                set_details_scroll(state, usize::MAX);
                return;
            }
            _ => {}
        }
    }
    // Tasks tab: the queue's own keys (spec §14.4). Tasks-tab-scoped, so `d`
    // does not collide with the Profiles tab's delete-profile, and `s`/`r` do
    // not collide with the global stop-test.
    if matches!(state.pane2_tab, crate::Pane2Tab::Tasks)
        && matches!(state.focused_pane, crate::FocusedPane::Pane2)
        && matches!(state.mode, crate::AppMode::List)
    {
        let queue_len = state.task_queue.len();
        match key.code {
            KeyCode::Up
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                state.tasks_cursor = state.tasks_cursor.saturating_sub(1);
                return;
            }
            KeyCode::Down
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                if queue_len > 0 && state.tasks_cursor + 1 < queue_len {
                    state.tasks_cursor += 1;
                }
                return;
            }
            KeyCode::Char('d') => {
                crate::ops::job_scheduler::remove_queued(state, state.tasks_cursor);
                // The cursor must not point past the shrunken queue.
                let len = state.task_queue.len();
                if len > 0 && state.tasks_cursor >= len {
                    state.tasks_cursor = len - 1;
                }
                return;
            }
            KeyCode::Char('s') => {
                crate::ops::job_scheduler::stop(state);
                return;
            }
            KeyCode::Char('r') => {
                crate::ops::job_scheduler::resume(state);
                return;
            }
            _ => {}
        }
        // else: fall through to main handler for quit/tab/help/etc.
    }

    // Sources tab: the group table's own keys (spec §1). Tab-scoped like the
    // sniffer's, so `a`/`e`/`d`/`u` do not collide with the Profiles tab.
    if matches!(state.pane1_tab, crate::Pane1Tab::Sources)
        && matches!(state.focused_pane, crate::FocusedPane::Pane1)
        && matches!(state.mode, crate::AppMode::List)
    {
        let is_sources_key = matches!(
            key.code,
            KeyCode::Up
                | KeyCode::Down
                | KeyCode::Char('a' | 'e' | 'd' | 'u' | 'A' | 'E' | 'D' | 'U' | ' ')
        ) && !key.modifiers.contains(KeyModifiers::CONTROL);
        if is_sources_key {
            crate::ui::sources::handle_key(state, key);
            return;
        }
        // else: fall through to main handler for quit/tab/help/etc.
    }

    // TargetPicker mode: route to target picker handler
    if matches!(&state.mode, crate::AppMode::TargetPicker { .. }) {
        logs::handle_target_picker_key(state, key);
        return;
    }

    match key.code {
        // Help mode: Esc/? closes; PgUp/PgDn/Home/End scroll wrapped rows.
        KeyCode::Char('?') | KeyCode::Esc if matches!(&state.mode, crate::AppMode::Help) => {
            state.mode = *state
                .previous_mode
                .take()
                .unwrap_or_else(|| Box::new(crate::AppMode::List));
        }
        KeyCode::Up if matches!(&state.mode, crate::AppMode::Help) => {
            state.help_scroll = state.help_scroll.saturating_sub(1);
        }
        KeyCode::Down if matches!(&state.mode, crate::AppMode::Help) => {
            state.help_scroll = state
                .help_scroll
                .saturating_add(1)
                .min(state.help_max_scroll.get());
        }
        KeyCode::PageUp if matches!(&state.mode, crate::AppMode::Help) => {
            state.help_scroll = state.help_scroll.saturating_sub(10);
        }
        KeyCode::PageDown if matches!(&state.mode, crate::AppMode::Help) => {
            state.help_scroll = state
                .help_scroll
                .saturating_add(10)
                .min(state.help_max_scroll.get());
        }
        KeyCode::Home if matches!(&state.mode, crate::AppMode::Help) => {
            state.help_scroll = 0;
        }
        KeyCode::End if matches!(&state.mode, crate::AppMode::Help) => {
            state.help_scroll = state.help_max_scroll.get();
        }
        // Open help overlay from any non-Help mode.
        KeyCode::Char('?') if !matches!(&state.mode, crate::AppMode::Help) => {
            state.previous_mode = Some(Box::new(state.mode.clone()));
            state.help_scroll = 0;
            state.mode = crate::AppMode::Help;
        }
        KeyCode::Char('q' | 'Q') => {
            if state.connected && state.confirmation.is_none() {
                state.confirmation = Some(ConfirmAction::Quit);
            } else {
                state.should_quit = true;
            }
        }
        KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) && state.connected => {
            state.disconnect();
        }

        // ── Pane shell keys (spec D2): app-level, before pane-scoped keys ──
        KeyCode::Tab | KeyCode::BackTab => {
            state.focused_pane = state.focused_pane.other();
        }
        KeyCode::Char('1') => {
            state.focused_pane = crate::FocusedPane::Pane1;
        }
        KeyCode::Char('2') => {
            state.focused_pane = crate::FocusedPane::Pane2;
        }
        // DNS tab (pane 1): tab-scoped, so `t`/`s`/Space do not collide with
        // the Profiles actions below.
        KeyCode::Char('t')
            if matches!(state.pane1_tab, crate::Pane1Tab::Dns)
                && matches!(state.focused_pane, crate::FocusedPane::Pane1)
                && matches!(state.mode, crate::AppMode::List) =>
        {
            job_scheduler::enqueue(
                state,
                TaskSpec {
                    kind: TaskKind::DnsTest,
                    target: BatchTarget::DEFAULT,
                    endpoint: None,
                    label: "Test DNS Resolvers".to_string(),
                },
            );
        }
        KeyCode::Char('s')
            if matches!(state.pane1_tab, crate::Pane1Tab::Dns)
                && matches!(state.focused_pane, crate::FocusedPane::Pane1)
                && matches!(state.mode, crate::AppMode::List) =>
        {
            crate::ops::dns::reload(state).await;
        }
        KeyCode::Char(' ')
            if matches!(state.pane1_tab, crate::Pane1Tab::Dns)
                && matches!(state.focused_pane, crate::FocusedPane::Pane1)
                && matches!(state.mode, crate::AppMode::List) =>
        {
            if let Some(row) = state.dns_resolvers.get(state.dns_selected) {
                let stamp = row.stamp.clone();
                crate::ops::dns::toggle_resolver(state, &stamp).await;
            }
        }
        KeyCode::Up
        | KeyCode::Down
        | KeyCode::PageUp
        | KeyCode::PageDown
        | KeyCode::Home
        | KeyCode::End
            if matches!(state.pane1_tab, crate::Pane1Tab::Dns)
                && matches!(state.focused_pane, crate::FocusedPane::Pane1)
                && matches!(state.mode, crate::AppMode::List) =>
        {
            crate::ui::dns::handle_key(state, key);
        }
        KeyCode::Char('[') => match state.focused_pane {
            crate::FocusedPane::Pane1 => {
                state.pane1_tab = state.pane1_tab.prev();
                crate::ui::sources::enter_sources_if_selected(state).await;
            }
            crate::FocusedPane::Pane2 => state.pane2_tab = state.pane2_tab.prev(),
        },
        KeyCode::Char(']') => match state.focused_pane {
            crate::FocusedPane::Pane1 => {
                state.pane1_tab = state.pane1_tab.next();
                crate::ui::sources::enter_sources_if_selected(state).await;
            }
            crate::FocusedPane::Pane2 => state.pane2_tab = state.pane2_tab.next(),
        },
        // Pane-2 height resize (spec D3): Alt+↑/↓, clamped 3..term/2.
        KeyCode::Up
            if key.modifiers.contains(KeyModifiers::ALT)
                && matches!(state.focused_pane, crate::FocusedPane::Pane2) =>
        {
            let h = state.pane2_rows().saturating_sub(2).max(3);
            state.pane2_height = h;
        }
        KeyCode::Down
            if key.modifiers.contains(KeyModifiers::ALT)
                && matches!(state.focused_pane, crate::FocusedPane::Pane2) =>
        {
            let h = (state.pane2_rows() + 2).min(state.term_height.get() / 2);
            state.pane2_height = h;
        }
        // Settings popup (spec D5). Until P3 lands it still renders as a
        // full screen; the key is the shell's entry point either way.
        KeyCode::Char(',') if matches!(state.mode, AppMode::List) => {
            state.enter_settings().await;
        }
        KeyCode::Up if state.profiles_active() => {
            if !state.nav_protocol_up() {
                crate::ops::profiles::move_selection(state, -1).await;
            }
        }
        KeyCode::Down if state.profiles_active() => {
            if !state.nav_protocol_down() {
                crate::ops::profiles::move_selection(state, 1).await;
            }
        }
        KeyCode::Home if state.profiles_active() => {
            crate::ops::profiles::goto_first(state).await;
        }
        KeyCode::End if state.profiles_active() => {
            crate::ops::profiles::goto_last(state).await;
        }
        KeyCode::PageUp if state.profiles_active() => {
            let page = state.term_height.get().saturating_sub(5) as isize;
            state.selected_sub = None;
            crate::ops::profiles::move_selection(state, -page).await;
        }
        KeyCode::PageDown if state.profiles_active() => {
            let page = state.term_height.get().saturating_sub(5) as isize;
            state.selected_sub = None;
            crate::ops::profiles::move_selection(state, page).await;
        }
        KeyCode::Enter | KeyCode::Char('g')
            if key.modifiers.contains(KeyModifiers::CONTROL) && state.profiles_active() =>
        {
            if let Some(id) = state.selected_profile_id() {
                state.connect_to_profile(id);
            }
        }
        KeyCode::Right if state.profiles_active() => {
            state.toggle_expand();
        }
        KeyCode::Left if state.profiles_active() => {
            state.collapse_expand();
        }
        KeyCode::Enter if state.profiles_active() => {
            if state.is_on_sub_row() {
                // Pin the selected protocol as the endpoint's default.
                let ep_id = state.selected_profile_id();
                let proto_id = state.selected_sub_protocol_id();
                if let (Some(ep), Some(p)) = (ep_id, proto_id) {
                    state.set_protocol_default(ep, p).await;
                }
            } else if let Some(id) = state.selected_profile_id() {
                state.set_active(&id.to_string()).await;
            }
        }
        KeyCode::Char(' ') if state.profiles_active() => {
            if let Some(id) = state.selected_profile_id() {
                state.toggle_multi_select(id);
            }
        }
        // Ctrl+A: select all rows on the loaded filtered page
        KeyCode::Char('a')
            if key.modifiers.contains(KeyModifiers::CONTROL) && state.profiles_active() =>
        {
            let ids: Vec<i64> = state
                .filtered_profiles()
                .map(|r| r.endpoint.id.get())
                .collect();
            for id in ids {
                state.multi_select.insert(id);
            }
        }
        // Ctrl+G: deselect all (Ctrl+Shift+A is the same as Ctrl+A on most terminals)
        KeyCode::Char('g')
            if key.modifiers.contains(KeyModifiers::CONTROL) && state.profiles_active() =>
        {
            state.multi_select.clear();
        }
        KeyCode::Char('/') if state.profiles_active() => {
            state.search_focused = true;
            let _ = execute!(std::io::stdout(), SetCursorStyle::BlinkingBlock);
        }
        KeyCode::Char('e')
            if key.modifiers.contains(KeyModifiers::CONTROL) && state.profiles_active() =>
        {
            state.mode = crate::AppMode::ExportScope { selected: 0 };
        }
        // Speed test menu
        KeyCode::Char('t' | 'T') if state.profiles_active() => {
            // Open on the first action; Up enters the target editor.
            state.mode = crate::AppMode::SpeedTestMenu { selected: 9 };
        }
        // Stop current speed test
        KeyCode::Char('s' | 'S')
            if state.profiles_active() && !state.testing_profiles.is_empty() =>
        {
            state.stop_speed_test();
            state.log_trace("info", "tui::ui", "Speed test stopped by user");
        }
        // CRUD shortcuts (profiles tab)
        KeyCode::Char('a' | 'A') if state.profiles_active() => {
            state.start_add_server();
        }
        KeyCode::Char('e' | 'E')
            if !key.modifiers.contains(KeyModifiers::CONTROL) && state.profiles_active() =>
        {
            if let Some(id) = state.selected_profile_id() {
                state.start_edit_profile(&id.to_string()).await;
            }
        }
        KeyCode::Char('g' | 'G') if state.profiles_active() => {
            // `g` jumps to the Sources tab (spec §1): subscription groups are
            // a pane-1 tab now, not a Settings section.
            state.pane1_tab = crate::Pane1Tab::Sources;
            state.focused_pane = crate::FocusedPane::Pane1;
            crate::ui::sources::enter_sources_if_selected(state).await;
        }
        KeyCode::Char('f' | 'F') if state.profiles_active() => {
            crate::ui::filter::open(state);
        }
        KeyCode::Char('p' | 'P') if state.profiles_active() => {
            state.begin_profile_scope_change();
            state.cycle_purgatory_view();
            state.reload_profiles().await;
        }
        KeyCode::Char('r' | 'R') if state.profiles_active() => {
            if matches!(state.purgatory_view, leas_db::models::LinkDomain::Purgatory)
                && let Some(id) = state.selected_profile_id()
            {
                state
                    .db
                    .restore_endpoint(crate::ops::profiles::endpoint_id_from_raw(id))
                    .await
                    .unwrap_or_default();
                state.reload_profiles().await;
            }
        }
        KeyCode::Char('x' | 'X') if state.profiles_active() => {
            // Manual DNS resolve (force — bypasses the TTL cache). No-op for
            // IP hosts (their address is already resolved).
            if let Some(ep_id) = state.selected_profile_id() {
                let host = state
                    .endpoints
                    .iter()
                    .find(|r| r.endpoint.id.get() == ep_id)
                    .map_or_default(|r| r.endpoint.display_host(&r.resolved_ips));
                crate::ops::enrich::spawn_dns_resolve(state, ep_id, true);
                state.log_trace("info", "tui::ui", &format!("Resolving {host} …"));
            }
        }
        KeyCode::Char('d' | 'D') if state.profiles_active() => {
            if state.multi_select.len() >= 2 {
                let ids: Vec<i64> = state.multi_select.iter().copied().collect();
                state.confirmation = Some(ConfirmAction::DeleteProfiles(ids));
            } else if let Some(id) = state.selected_profile_id() {
                state.confirmation = Some(ConfirmAction::DeleteProfile(id));
            }
        }
        KeyCode::Char('S')
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && key.modifiers.contains(KeyModifiers::SHIFT)
                && state.profiles_active() =>
        {
            // Copy the active protocol's share URL. The typed
            // `format_share_url(&ParsedProto, &EndpointEssentials)` equivalent
            // is `ProtocolConfig::reconstruct_proto(&endpoint_essentials)` —
            // the config must be loaded WITH its deferred data included.
            let Some((endpoint, addresses, pid)) = state.selected_profile_id().and_then(|id| {
                let row = state
                    .filtered_profiles()
                    .find(|r| r.endpoint.id.get() == id)?;
                let (_, protocol) = row.active_protocol()?;
                Some((row.endpoint.clone(), row.resolved_ips.clone(), protocol.id))
            }) else {
                state.log_trace("warn", "tui::ui", "No active protocol to copy");
                return;
            };
            let essentials = leas_db::models::endpoint_essentials(&endpoint, &addresses);
            let url = match crate::state::load_protocol_with_config(&state.db, pid).await {
                Ok(Some(p)) if !p.config.is_unloaded() => {
                    p.config.get().0.reconstruct_proto(&essentials).ok()
                }
                _ => None,
            };
            match url {
                Some(url) => {
                    if let Err(error) = crate::ops::clipboard::set_text(url) {
                        state.log_trace("error", "tui::ui", &format!("Copy failed: {error}"));
                    }
                }
                None => state.log_trace(
                    "error",
                    "tui::ui",
                    "Failed to reconstruct share URL for this profile",
                ),
            }
        }
        KeyCode::Esc => {
            if !state.actions_compact && state.term_height.get() < 20 {
                state.actions_compact = true; // close overlay in small terminal
            } else if state.confirmation.is_some() {
                state.confirmation = None;
            } else {
                state.filter_cache_valid.set(false);
            }
        }
        _ => {}
    }
}

/// Screen-modes that still own the whole content area. Settings moved to a
/// popup overlay in P3 (spec D5); Add/Edit/Import/Batch follow in the same
/// pattern once their popup interiors are verified.
const fn is_screen_mode(mode: &crate::AppMode) -> bool {
    matches!(
        mode,
        crate::AppMode::AddServer { .. }
            | crate::AppMode::EditServer { .. }
            | crate::AppMode::ImportUrl { .. }
            | crate::AppMode::BatchImport { .. }
    )
}

/// Base content: one dispatch — a screen-mode owns the area, else the tab does.
/// Replaces the three duplicated per-tab `match` blocks this render fn carried.
fn render_base(frame: &mut Frame, area: ratatui::layout::Rect, state: &AppState) {
    match &state.mode {
        crate::AppMode::AddServer { .. } | crate::AppMode::EditServer { .. } => {
            add_server::render(frame, area, state);
        }
        crate::AppMode::ImportUrl { .. } => {
            add_server::render_import_url(frame, area, state);
        }
        crate::AppMode::BatchImport { .. } => {
            add_server::render_batch_import(frame, area, state);
        }
        crate::AppMode::GroupForm { .. } => {
            sources::render_group_form(frame, area, state);
        }
        crate::AppMode::Settings { .. } => {
            settings::render(frame, area, state);
        }
        _ => render_pane1(frame, area, state),
    }
}

/// Pane 1 content (spec §6): Profiles, the per-host sniffer, the
/// subscription sources table, or the log viewer.
fn render_pane1(frame: &mut Frame, area: ratatui::layout::Rect, state: &AppState) {
    match state.pane1_tab {
        crate::Pane1Tab::Profiles => profiles::render(frame, area, state),
        crate::Pane1Tab::Sniffer => sniffer::render(frame, area, state),
        crate::Pane1Tab::Dns => dns::render(frame, area, state),
        crate::Pane1Tab::Sources => sources::render(frame, area, state),
        crate::Pane1Tab::Logs => logs::render_inner(frame, area, state),
    }
}

/// Pane 2 content (spec §6): Details (the selected server's facts + the DB
/// aggregates) or Metrics (the merged dynamic view).
fn render_pane2(frame: &mut Frame, area: ratatui::layout::Rect, state: &AppState) {
    match state.pane2_tab {
        crate::Pane2Tab::Details => details::render(frame, area, state),
        crate::Pane2Tab::Metrics => metrics::render(frame, area, state),
        crate::Pane2Tab::Tasks => tasks::render(frame, area, state),
    }
}

/// Pane border title with the inline tab bar (spec D6): `1: [Profiles] Logs` —
/// active tab bracketed and accent-bold, inactive plain muted.
fn pane_title(
    index: &'static str,
    tabs: &[(&'static str, bool)],
    counter: Option<&'static str>,
    theme: &opaline::Theme,
) -> Line<'static> {
    let accent = ThemeStyles::container_title(theme);
    let muted = ThemeStyles::hint(theme);
    let bold = accent.add_modifier(Modifier::BOLD);
    // Every piece is a `&'static str`: the title is rebuilt each frame, so a
    // `String` per tab (and a `format!("[{label}]")` per active tab) was churn.
    let mut spans = vec![Span::raw(" "), Span::styled(index, bold), Span::raw(" ")];
    for (i, (label, active)) in tabs.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        if *active {
            spans.push(Span::styled("[", bold));
            spans.push(Span::styled(*label, bold));
            spans.push(Span::styled("]", bold));
        } else {
            spans.push(Span::styled(*label, muted));
        }
    }
    if let Some(counter) = counter {
        spans.push(Span::raw("  "));
        spans.push(Span::styled(counter, muted));
    }
    spans.push(Span::raw(" "));
    Line::from(spans)
}

/// Overlays, in stack order (later draws on top). Precedence: a modal confirm
/// outranks everything, then the transient pop-ups, then help. One list instead
/// of per-mode early returns.
fn overlay_stack(state: &AppState) -> Vec<OverlayKind> {
    let mut kinds = Vec::new();
    match &state.mode {
        crate::AppMode::Settings { .. } => kinds.push(OverlayKind::Settings),
        crate::AppMode::SpeedTestMenu { .. } => kinds.push(OverlayKind::SpeedTest),
        crate::AppMode::FilterPopup { .. } => kinds.push(OverlayKind::Filter),
        crate::AppMode::TargetPicker { .. } => kinds.push(OverlayKind::TargetPicker),
        crate::AppMode::Help => kinds.push(OverlayKind::Help),
        crate::AppMode::ExportScope { .. }
        | crate::AppMode::ExportDestination { .. }
        | crate::AppMode::ExportPath { .. } => kinds.push(OverlayKind::Export),
        _ => {}
    }
    if state.confirmation.is_some() {
        kinds.push(OverlayKind::Confirmation);
    }
    kinds
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlayKind {
    Settings,
    SpeedTest,
    TargetPicker,
    Export,
    Filter,
    Help,
    Confirmation,
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    async fn state_with(mode: crate::AppMode) -> crate::AppState {
        let mut s = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        s.mode = mode;
        s
    }

    /// Text of every cell, row by row (`TestBackend` has no text accessor).
    fn screen_text(terminal: &ratatui::Terminal<ratatui::backend::TestBackend>) -> String {
        let buffer = terminal.backend().buffer();
        let area = *buffer.area();
        (0..area.height)
            .map(|y| {
                (0..area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn settings_mode() -> crate::AppMode {
        crate::AppMode::Settings {
            mode: crate::SettingsMode::Split {
                focus: crate::SplitFocus::Tree,
                right: crate::SplitRightPane::Form {
                    section: crate::SettingsSection::Gui,
                    fields: Vec::new(),
                    focus_index: 0,
                    form_errors: std::collections::HashMap::new(),
                },
            },
        }
    }

    /// At the standard 80x24 terminal, the default pane-2 height leaves room
    /// for the Profiles header and at least one data row.
    #[tokio::test]
    async fn default_80x24_renders_profile_rows() {
        let state = crate::ops::profiles::test_support::test_state(vec![
            crate::ops::profiles::test_support::fake_row(1, "example.com", 1),
        ])
        .await;
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| render(frame, &state)).unwrap();
        let text = screen_text(&terminal);
        assert!(text.contains("example.com"), "profile row missing:\n{text}");
        assert!(text.contains("Address"), "grid header missing:\n{text}");
        assert!(pane2_rows_for_height(24, 16, false) <= 12);
        assert_eq!(pane2_rows_for_height(40, 16, false), 16);
    }

    /// The popup uses the full useful width on a 120-col terminal: 140 wide
    /// gives 118 (140-4), not the old 110 cap.
    #[tokio::test]
    async fn settings_popup_caps_at_118() {
        let state = state_with(settings_mode()).await;
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(140, 44)).unwrap();
        terminal
            .draw(|frame| {
                render_overlay(OverlayKind::Settings, frame, frame.area(), &state);
            })
            .unwrap();
        // Popup left edge: (140 - 118) / 2 = 11; the top border row sits just
        // under the pane-1 frame.
        let buffer = terminal.backend().buffer();
        assert_eq!(buffer[(11, 2)].symbol(), "┌", "popup starts at col 11");
        assert_eq!(buffer[(128, 2)].symbol(), "┐", "popup ends at col 128");
    }

    /// Below ~40x12 the four bands fight for rows; the popup says so instead
    /// of drawing a garbage layout.
    #[tokio::test]
    async fn tiny_area_renders_only_the_guard_line() {
        let state = state_with(settings_mode()).await;
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(30, 10)).unwrap();
        terminal
            .draw(|frame| {
                render_overlay(OverlayKind::Settings, frame, frame.area(), &state);
            })
            .unwrap();
        let text = screen_text(&terminal);
        assert!(
            text.contains("Settings needs 40x12"),
            "guard line missing:\n{text}"
        );
        assert!(!text.contains("Sections"), "bands must not render:\n{text}");
    }

    #[tokio::test]
    async fn confirmation_outranks_every_popup() {
        let mut s = state_with(crate::AppMode::Help).await;
        s.confirmation = Some(crate::ConfirmAction::Quit);
        assert_eq!(
            overlay_stack(&s),
            vec![OverlayKind::Help, OverlayKind::Confirmation]
        );
    }

    #[tokio::test]
    async fn popups_are_ordered_and_exclusive_per_mode() {
        assert_eq!(
            overlay_stack(
                &state_with(crate::AppMode::Settings {
                    mode: crate::SettingsMode::Split {
                        focus: crate::SplitFocus::Tree,
                        right: crate::SplitRightPane::Form {
                            section: crate::SettingsSection::Gui,
                            fields: Vec::new(),
                            focus_index: 0,
                            form_errors: std::collections::HashMap::new(),
                        },
                    },
                })
                .await
            ),
            vec![OverlayKind::Settings]
        );
        assert_eq!(
            overlay_stack(&state_with(crate::AppMode::SpeedTestMenu { selected: 0 }).await),
            vec![OverlayKind::SpeedTest]
        );
        assert_eq!(
            overlay_stack(&state_with(crate::AppMode::ExportScope { selected: 0 }).await),
            vec![OverlayKind::Export]
        );
        assert_eq!(
            overlay_stack(&state_with(crate::AppMode::List).await),
            vec![]
        );
    }

    #[tokio::test]
    async fn form_screen_modes_still_own_the_base_area() {
        // Add/Edit/Import/Batch keep rendering as full screens (P3 moved only
        // Settings to a popup).
        assert_eq!(
            overlay_stack(
                &state_with(crate::AppMode::ImportUrl {
                    input: String::new(),
                    error: None,
                })
                .await
            ),
            vec![]
        );
    }
}

fn render_overlay(
    kind: OverlayKind,
    frame: &mut Frame,
    area: ratatui::layout::Rect,
    state: &AppState,
) {
    match kind {
        OverlayKind::Settings => {
            // Centered popup over the pane shell (spec D5 dims): width
            // clamp(w-4, 50, 118), height clamp(h-2, 20, 40). 118 uses the
            // full useful width on a 120-col terminal.
            let w = area.width.saturating_sub(4).clamp(50, 118).min(area.width);
            // Clamp to the live area: on a screen shorter than the minimum the
            // frame used to be clipped, losing its own border (spec D1).
            let h = area.height.saturating_sub(2).clamp(20, 40).min(area.height);
            let x = area.x + (area.width.saturating_sub(w)) / 2;
            let y = area.y + (area.height.saturating_sub(h)) / 2;
            let popup = Rect::new(x, y, w, h);
            // Reset the popup footprint so the pane content underneath never
            // bleeds through (a bg-only Block styles cells but leaves their
            // symbols in place). No background fill of its own: the settings
            // surface shares the app background, as in the reference, where
            // `theme::clear()` paints every modal AND the app with one
            // `palette.background`. The previous `bg.surface` fill was not an
            // opaline token at all — it resolved to the fallback grey
            // (#808080), a grey slab whose text colours were then unreadable.
            frame.render_widget(ratatui::widgets::Clear, popup);
            // Modal frame: title carries the dirty marker (spec D5/P3).
            let dirty = if settings::form_is_dirty(state) {
                " *"
            } else {
                ""
            };
            let theme = state.theme();
            // Hints live in the popup's bottom border (spec D9), as in the
            // reference; the app status bar drops its own settings hints.
            let hints = settings::footer_hints(state, popup.width);
            let outer = Block::default()
                .title(format!(" Settings{dirty} "))
                .title_bottom(
                    Line::from(hints)
                        .alignment(Alignment::Right)
                        .style(ThemeStyles::hint(theme)),
                )
                .borders(Borders::ALL)
                .border_style(ThemeStyles::container_border_focused(theme))
                .title_style(ThemeStyles::container_title(theme))
                .padding(Padding::horizontal(1));
            let inner = outer.inner(popup);
            frame.render_widget(outer, popup);
            settings::render(frame, inner, state);
        }
        OverlayKind::SpeedTest => render_speed_test_menu(frame, area, state),
        OverlayKind::TargetPicker => logs::render_target_picker(frame, area, state),
        OverlayKind::Export => export::render(frame, area, state),
        OverlayKind::Filter => filter::render(frame, area, state),
        OverlayKind::Help => render_help_overlay(frame, area, state),
        OverlayKind::Confirmation => render_any_confirmation(frame, area, state),
    }
}

/// Effective pane-2 height. Reserves pane 1 at least 10 rows (border + filter
/// strip + header/body + footer) plus the log row and status bar, so 80x24
/// renders profile rows instead of a zero-height grid.
fn pane2_rows_for_height(term_height: u16, requested: u16, compact: bool) -> u16 {
    if compact || term_height < 20 {
        return 1;
    }
    let max = term_height.saturating_sub(12).max(3);
    requested.min(max).max(3)
}

fn render(frame: &mut Frame, state: &AppState) {
    let area = frame.area();
    let theme = state.theme();
    let pane1_focused = matches!(state.focused_pane, crate::FocusedPane::Pane1);
    state.sniffer_visible.store(
        !is_screen_mode(&state.mode) && matches!(state.pane1_tab, crate::Pane1Tab::Sniffer),
        std::sync::atomic::Ordering::Relaxed,
    );
    let pane2_focused = matches!(state.focused_pane, crate::FocusedPane::Pane2);

    // Screen-modes (Add/Edit/Import/Batch/Settings) still own the whole area
    // until P3 moves them to popups.
    if is_screen_mode(&state.mode) {
        // Screen modes own the content area; the status bar still gets its
        // own bottom row (it used to receive the whole area).
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(1)])
            .split(area);
        render_base(frame, rows[0], state);
        for kind in overlay_stack(state) {
            render_overlay(kind, frame, rows[0], state);
        }
        crate::ui::status_bar::render(frame, rows[1], state);
        return;
    }

    // Pane shell (spec §6): pane 1 (top, Min) / pane 2 (per-tab height) / status.
    // Compact is decided per frame (tui-polish D6): terminals under 20 rows
    // always collapse pane 2 to the one-line bar so the table keeps its
    // viewport; otherwise F1's session toggle and the per-tab default apply.
    let small = area.height < 20;
    let collapse_p2 = !matches!(state.pane1_tab, crate::Pane1Tab::Profiles)
        && matches!(state.pane2_tab, crate::Pane2Tab::Details)
        && state.pane2_height == 0;
    let pane2_rows = if collapse_p2 {
        1
    } else {
        pane2_rows_for_height(
            area.height,
            state.pane2_rows(),
            state.actions_compact || small,
        )
    };
    // The shell-level log row: dropped when pane 2 is compact (no room), on
    // small terminals, and while no recent event exists (no permanent `—`).
    let log_row = pane2_rows > 1 && !small && state.log_cache.iter().next_back().is_some();
    // At most four rows: pane 1, pane 2, the optional log row, the status bar.
    let constraints = [
        Constraint::Min(6),             // 0: pane 1
        Constraint::Length(pane2_rows), // 1: pane 2
        Constraint::Length(1),          // 2: log row (when present)
        Constraint::Length(1),          // last: status bar
    ];
    let constraint_count = if log_row { 4 } else { 3 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(&constraints[..constraint_count])
        .split(area);
    let status_index = chunks.len() - 1;

    // Pane 1: framed, inline tab bar, content.
    let p1_tabs: &[(&str, bool)] = &[
        (
            "Profiles",
            matches!(state.pane1_tab, crate::Pane1Tab::Profiles),
        ),
        (
            "Sniffer",
            matches!(state.pane1_tab, crate::Pane1Tab::Sniffer),
        ),
        ("DNS", matches!(state.pane1_tab, crate::Pane1Tab::Dns)),
        (
            "Sources",
            matches!(state.pane1_tab, crate::Pane1Tab::Sources),
        ),
        ("Logs", matches!(state.pane1_tab, crate::Pane1Tab::Logs)),
    ];
    let p1_border = if pane1_focused {
        ThemeStyles::container_border_focused(theme)
    } else {
        ThemeStyles::container_border(theme)
    };
    let p1_block = Block::default()
        .title(pane_title("1:", p1_tabs, None, theme))
        .borders(Borders::ALL)
        .border_style(p1_border);
    let p1_inner = p1_block.inner(chunks[0]);
    frame.render_widget(p1_block, chunks[0]);
    render_pane1(frame, p1_inner, state);

    // Pane 2: framed with the tab bar, or — at one row (small terminal /
    // F1) — a borderless compact bar so the frame does not eat the row.
    let compact_p2 = pane2_rows <= 1;
    let p2_tabs: &[(&str, bool)] = &[
        (
            "Details",
            matches!(state.pane2_tab, crate::Pane2Tab::Details),
        ),
        (
            "Metrics",
            matches!(state.pane2_tab, crate::Pane2Tab::Metrics),
        ),
        ("Tasks", matches!(state.pane2_tab, crate::Pane2Tab::Tasks)),
    ];
    let p2_border = if pane2_focused {
        ThemeStyles::container_border_focused(theme)
    } else {
        ThemeStyles::container_border(theme)
    };
    if compact_p2 {
        // Compact = one line of the GLOBAL bucket counts only (spec D16): no
        // view total (the footer's), no server identity (the footer's).
        details::render_compact(frame, chunks[1], state);
    } else {
        let p2_block = Block::default()
            .title(pane_title("2:", p2_tabs, None, theme))
            .borders(Borders::ALL)
            .border_style(p2_border);
        let p2_inner = p2_block.inner(chunks[1]);
        frame.render_widget(p2_block, chunks[1]);
        render_pane2(frame, p2_inner, state);
    }

    // The shell-level log row: the newest log line with its target tag, between
    // pane 2's bottom border and the status bar (spec D13).
    if log_row && let Some(entry) = state.log_cache.iter().next_back() {
        let line = Line::from(vec![
            Span::raw("  "),
            Span::styled(entry.level.as_str(), ThemeStyles::hint(theme)),
            Span::raw(" ["),
            Span::styled(entry.target.as_str(), ThemeStyles::footer_value(theme)),
            Span::raw("] "),
            Span::styled(entry.message.as_str(), ThemeStyles::footer_value(theme)),
        ]);
        frame.render_widget(Paragraph::new(line), chunks[status_index - 1]);
    }

    // Overlays paint over the whole shell (spec D1).
    for kind in overlay_stack(state) {
        render_overlay(kind, frame, area, state);
    }
    crate::ui::status_bar::render(frame, chunks[status_index], state);
}
fn help_content(state: &AppState) -> Vec<(&'static str, &'static str)> {
    match &state.mode {
        crate::AppMode::Help => match state
            .previous_mode
            .as_deref()
            .cloned()
            .unwrap_or(AppMode::List)
        {
            // The Settings popup carries its own hints in its bottom border, but
            // `?` inside it used to fall through to the generic rows, which
            // promised "Cycle tabs" in the one screen that has no tabs.
            AppMode::SpeedTestMenu { .. } => vec![
                ("↑↓", "Navigate test actions"),
                ("← → / Space", "Change target domain / toggle a state"),
                ("Enter", "Run the selected action"),
                ("r", "Reset target to defaults"),
                ("s", "Save target"),
                ("Esc", "Close the menu"),
                ("?", "Toggle this help"),
            ],
            AppMode::FilterPopup { .. } => vec![
                ("↑↓", "Navigate state rows"),
                ("Space", "Toggle a state (or All)"),
                ("Enter", "Apply and save the filter, then reload"),
                ("s", "Save pending filter without closing"),
                ("r", "Reset to the view's default states"),
                ("Esc", "Cancel and discard pending edits"),
                ("?", "Toggle this help"),
            ],
            AppMode::Settings { .. } => vec![
                ("↑↓", "Navigate sections"),
                ("←", "Collapse the section's group"),
                ("→", "Expand a collapsed group, else focus the fields"),
                ("Enter", "Focus the section's fields"),
                ("Tab / Ctrl+W", "Move focus between Sections and Values"),
                ("↑↓ (Values)", "Move between fields"),
                ("Space / Enter", "Advance a selector (wraps)"),
                ("← →", "Step a selector back / forward"),
                ("Ctrl+S", "Save the section"),
                ("Esc", "Back / cancel the filter / close"),
            ],
            AppMode::List if matches!(state.focused_pane, crate::FocusedPane::Pane2) => {
                match state.pane2_tab {
                    crate::Pane2Tab::Details => vec![
                        ("↑↓ / PgUp PgDn", "Scroll the selected link facts"),
                        ("[ / ]", "Cycle pane-2 tabs"),
                        ("Tab / 1", "Return focus to pane 1"),
                        ("?", "Toggle this help"),
                        ("q / Ctrl+C", "Quit"),
                    ],
                    crate::Pane2Tab::Metrics | crate::Pane2Tab::Tasks => vec![
                        ("[ / ]", "Cycle pane-2 tabs"),
                        ("Tab / 1", "Return focus to pane 1"),
                        ("?", "Toggle this help"),
                        ("q / Ctrl+C", "Quit"),
                    ],
                }
            }
            AppMode::List => match state.pane1_tab {
                crate::Pane1Tab::Profiles => vec![
                    ("↑↓ / PgUp PgDn", "Navigate profiles"),
                    ("← →", "Expand / collapse endpoint"),
                    ("↑↓ (expanded)", "Navigate protocol variants (panel)"),
                    ("Enter", "Set as active server / Activate variant"),
                    ("Ctrl+Enter", "Connect to selected server"),
                    ("Ctrl+G", "Connect to selected server"),
                    ("Space", "Toggle multi-select"),
                    ("x", "Resolve DNS of selected endpoint"),
                    ("a", "Add new server"),
                    ("e", "Edit selected server"),
                    ("d", "Delete selected server(s)"),
                    ("g", "Open Sources tab"),
                    ("t", "Open Tests menu (endpoint row = batch)"),
                    ("/", "Search/filter"),
                    ("Ctrl+V", "Import share URL"),
                    ("Ctrl+Shift+S", "Copy share URL"),
                    ("Tab / Shift+Tab", "Switch pane focus (1 / 2 jump)"),
                    ("[ / ]", "Cycle the focused pane's tabs"),
                    (",", "Open Settings popup"),
                    ("Ctrl+D", "Disconnect"),
                    ("?", "Toggle this help"),
                    ("q / Ctrl+C", "Quit"),
                ],
                crate::Pane1Tab::Dns => vec![
                    ("↑↓ / PgUp / PgDn", "Navigate resolvers"),
                    ("Home / End", "First / last resolver"),
                    ("t", "Test every resolver"),
                    ("s", "Re-apply the fastest pool"),
                    ("Space", "Enable/disable the selected resolver"),
                    ("[ / ]", "Cycle the focused pane's tabs"),
                ],
                crate::Pane1Tab::Sources => vec![
                    ("↑↓", "Navigate sources"),
                    ("Space", "Toggle the selected group"),
                    ("a", "Add a subscription group"),
                    ("A", "Add a DNS source"),
                    ("e", "Edit the selected group"),
                    ("d", "Delete selected group(s)"),
                    ("u", "Update every group"),
                    ("g", "Return to Profiles from the shell"),
                    ("[ / ]", "Cycle the focused pane's tabs"),
                ],
                crate::Pane1Tab::Sniffer => vec![
                    ("↑↓", "Scroll hosts"),
                    ("PgUp / PgDn", "Page up/down"),
                    ("Home / End", "Jump to first/last host"),
                    ("[ / ]", "Cycle the focused pane's tabs"),
                    ("Tab / Shift+Tab", "Switch pane focus (1 / 2 jump)"),
                    ("?", "Toggle this help"),
                    ("q / Ctrl+C", "Quit"),
                ],
                crate::Pane1Tab::Logs => vec![
                    ("↑↓", "Scroll logs"),
                    ("PgUp / PgDn", "Page up/down"),
                    ("Home / End", "Jump to oldest/newest"),
                    ("c", "Clear log cache"),
                    ("Del", "Purge all logs from database"),
                    ("t", "Open target filter"),
                    ("d", "Dump DB query monitor"),
                    ("?", "Toggle this help"),
                    ("q / Ctrl+C", "Quit"),
                ],
            },
            _ => vec![
                ("Tab / Shift+Tab", "Move focus"),
                ("?", "Toggle this help"),
                ("q / Ctrl+C", "Quit"),
            ],
        },
        _ => Vec::new(),
    }
}

fn wrap_help_text(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![String::new()];
    }
    let mut out = Vec::new();
    let mut line = String::new();
    let mut line_w = 0usize;
    for word in text.split_whitespace() {
        let w = unicode_width::UnicodeWidthStr::width(word);
        if line_w > 0 && line_w + 1 + w > width {
            out.push(std::mem::take(&mut line));
            line_w = 0;
        }
        if line_w > 0 {
            line.push(' ');
            line_w += 1;
        }
        line.push_str(word);
        line_w += w;
    }
    if !line.is_empty() || out.is_empty() {
        out.push(line);
    }
    out
}

fn render_help_overlay(frame: &mut Frame, area: Rect, state: &AppState) {
    let theme = state.theme();
    let content = help_content(state);
    let max_key = content
        .iter()
        .map(|(k, _)| unicode_width::UnicodeWidthStr::width(*k))
        .max()
        .unwrap_or(6)
        .min(20);
    let desired = content
        .iter()
        .map(|(_, d)| max_key + 4 + unicode_width::UnicodeWidthStr::width(*d))
        .max()
        .unwrap_or(40)
        .min(78);
    let popup_width = (desired as u16 + 4)
        .min(area.width.saturating_sub(4))
        .max(24);
    let body_width = popup_width.saturating_sub(4) as usize;
    let desc_width = body_width.saturating_sub(max_key + 3).max(8);
    let mut lines: Vec<Line> = Vec::new();
    for (key, desc) in &content {
        let chunks = wrap_help_text(desc, desc_width);
        for (i, chunk) in chunks.iter().enumerate() {
            let key_cell = if i == 0 {
                format!(" {key:<max_key$}  ")
            } else {
                format!(" {:max_key$}  ", " ")
            };
            lines.push(Line::from(vec![
                Span::styled(key_cell, crate::ui::theme::ThemeStyles::hint(theme)),
                Span::styled(chunk.clone(), ThemeStyles::footer_value(theme)),
            ]));
        }
    }
    let popup_height = (lines.len() as u16 + 2).min(area.height.saturating_sub(4));
    let body_rows = popup_height.saturating_sub(2) as usize;
    let footer = usize::from(lines.len() > body_rows && body_rows > 0);
    let content_rows = body_rows.saturating_sub(footer);
    let max_scroll = lines.len().saturating_sub(content_rows);
    state.help_max_scroll.set(max_scroll);
    let scroll = state.help_scroll.min(max_scroll);
    let mut visible: Vec<Line> = lines
        .iter()
        .skip(scroll)
        .take(content_rows)
        .cloned()
        .collect();
    if footer > 0 {
        visible.push(Line::from(Span::styled(
            format!(
                " ▼ {}-{}/{} ",
                scroll + 1,
                scroll + visible.len(),
                lines.len()
            ),
            crate::ui::theme::ThemeStyles::hint(theme),
        )));
    }
    let lines = visible;

    frame.render_widget(ratatui::widgets::Clear, area);
    let para = Paragraph::new(lines).alignment(Alignment::Left);
    let sized = KnownSizeWrapper::new(para, popup_width as usize, popup_height as usize);
    let popup = Popup::new(sized)
        .title(" Keyboard Shortcuts ")
        .border_set(ratatui::symbols::border::ROUNDED)
        .style(ThemeStyles::dialog(theme));
    frame.render_widget(popup, area);
}

/// A typed row in the test menu.
enum SpeedTestMenuItem {
    Domain,
    State(State),
    Group(&'static str),
    Action(&'static str),
}

const TARGET_STATES: [(State, &str); 7] = [
    (State::Alive, "Alive"),
    (State::Degraded, "Degraded"),
    (State::TransportOnly, "Transport only"),
    (State::Unverified, "New / unverified"),
    (State::Failed, "Failed"),
    (State::Unresolved, "Unresolved"),
    (State::Untestable, "Untestable [n-a]"),
];

const SPEED_TEST_MENU_ITEMS: &[SpeedTestMenuItem] = &[
    SpeedTestMenuItem::Domain,
    SpeedTestMenuItem::State(State::Alive),
    SpeedTestMenuItem::State(State::Degraded),
    SpeedTestMenuItem::State(State::TransportOnly),
    SpeedTestMenuItem::State(State::Unverified),
    SpeedTestMenuItem::State(State::Failed),
    SpeedTestMenuItem::State(State::Unresolved),
    SpeedTestMenuItem::State(State::Untestable),
    SpeedTestMenuItem::Group("Selected"),
    SpeedTestMenuItem::Action("Fast Test (Selected)"),
    SpeedTestMenuItem::Action("Real Test (Selected)"),
    SpeedTestMenuItem::Action("Speed Test (Selected)"),
    SpeedTestMenuItem::Action("UDP Test (Selected)"),
    SpeedTestMenuItem::Group("Batch"),
    SpeedTestMenuItem::Action("Fast Test (Batch)"),
    SpeedTestMenuItem::Action("Real Test (Batch)"),
    SpeedTestMenuItem::Action("Speed Test (Batch)"),
    SpeedTestMenuItem::Action("Fill Exit IPs (Batch)"),
    SpeedTestMenuItem::Group("Maintenance"),
    SpeedTestMenuItem::Action("Retry Failed DNS Lookups"),
    SpeedTestMenuItem::Action("Update Geo Data"),
    SpeedTestMenuItem::Action("Compact Duplicate Endpoints"),
    SpeedTestMenuItem::Action("Remove Bad Servers"),
    SpeedTestMenuItem::Group("Danger"),
    SpeedTestMenuItem::Action("Stop Testing"),
    SpeedTestMenuItem::Action("Clear All Stats"),
];

const fn batch_domain(code: u8) -> LinkDomain {
    match code {
        1 => LinkDomain::Purgatory,
        2 => LinkDomain::All,
        _ => LinkDomain::Active,
    }
}

fn current_batch_target(state: &AppState) -> BatchTarget {
    BatchTarget::new(
        batch_domain(state.config.filters.batch_domain),
        StateMask::from_bits_truncate(state.config.filters.batch_states),
    )
    .unwrap_or(BatchTarget::DEFAULT)
}

const fn store_batch_target(state: &mut AppState, target: BatchTarget) {
    state.config.filters.batch_domain = target.domain().as_u8();
    state.config.filters.batch_states = target.states().bits();
}

const fn selectable_step(items: &[SpeedTestMenuItem], selected: usize, step: isize) -> usize {
    let mut index = selected;
    loop {
        if step < 0 {
            if index == 0 {
                return index;
            }
            index -= 1;
        } else {
            if index + 1 >= items.len() {
                return index;
            }
            index += 1;
        }
        if !matches!(items[index], SpeedTestMenuItem::Group(_)) {
            return index;
        }
    }
}

async fn dispatch_menu_action(state: &mut AppState, label: &'static str) {
    let target = current_batch_target(state);
    let on_sub = state.is_on_sub_row();
    let ep_id = state.selected_profile_id();
    let (proto_id, multi) = {
        let row = ep_id.and_then(|id| state.endpoints.iter().find(|r| r.endpoint.id.get() == id));
        let multi = row.is_some_and(|r| r.protocols.len() > 1);
        let pid = if on_sub {
            state.selected_sub_protocol_id()
        } else {
            row.and_then(|r| r.active_protocol().map(|(_, p)| p.id.get()))
        };
        (pid, multi)
    };
    match label {
        "Fast Test (Selected)" => {
            let spec = if on_sub || !multi {
                proto_id.map(|id| TaskSpec {
                    kind: TaskKind::FastTest,
                    target: BatchTarget::DEFAULT,
                    endpoint: Some((ep_id.unwrap_or_default(), id)),
                    label: label.to_string(),
                })
            } else {
                Some(TaskSpec {
                    kind: TaskKind::MultiFastTest,
                    target: BatchTarget::DEFAULT,
                    endpoint: None,
                    label: label.to_string(),
                })
            };
            if let Some(spec) = spec {
                job_scheduler::enqueue(state, spec);
            }
        }
        "Real Test (Selected)" => {
            let spec = if on_sub || !multi {
                proto_id.map(|id| TaskSpec {
                    kind: TaskKind::RealTest,
                    target: BatchTarget::DEFAULT,
                    endpoint: Some((ep_id.unwrap_or_default(), id)),
                    label: label.to_string(),
                })
            } else {
                Some(TaskSpec {
                    kind: TaskKind::MultiRealTest,
                    target: BatchTarget::DEFAULT,
                    endpoint: None,
                    label: label.to_string(),
                })
            };
            if let Some(spec) = spec {
                job_scheduler::enqueue(state, spec);
            }
        }
        "Speed Test (Selected)" => {
            if let Some(id) = proto_id {
                job_scheduler::enqueue(
                    state,
                    TaskSpec {
                        kind: TaskKind::SpeedTest,
                        target: BatchTarget::DEFAULT,
                        endpoint: Some((ep_id.unwrap_or_default(), id)),
                        label: label.to_string(),
                    },
                );
            }
        }
        "UDP Test (Selected)" => {
            if let Some(id) = proto_id {
                job_scheduler::enqueue(
                    state,
                    TaskSpec {
                        kind: TaskKind::UdpTest,
                        target: BatchTarget::DEFAULT,
                        endpoint: Some((ep_id.unwrap_or_default(), id)),
                        label: label.to_string(),
                    },
                );
            }
        }
        "Fast Test (Batch)" => {
            job_scheduler::enqueue(
                state,
                TaskSpec {
                    kind: TaskKind::FastTest,
                    target,
                    endpoint: None,
                    label: label.to_string(),
                },
            );
        }
        "Real Test (Batch)" => {
            job_scheduler::enqueue(
                state,
                TaskSpec {
                    kind: TaskKind::RealTest,
                    target,
                    endpoint: None,
                    label: label.to_string(),
                },
            );
        }
        "Speed Test (Batch)" => {
            job_scheduler::enqueue(
                state,
                TaskSpec {
                    kind: TaskKind::SpeedTestBatch,
                    target,
                    endpoint: None,
                    label: label.to_string(),
                },
            );
        }
        "Fill Exit IPs (Batch)" => {
            job_scheduler::enqueue(
                state,
                TaskSpec {
                    kind: TaskKind::FillExitIps,
                    target,
                    endpoint: None,
                    label: label.to_string(),
                },
            );
        }
        "Remove Bad Servers" if !job_scheduler::is_busy(state) => {
            state.remove_failed_servers().await;
        }
        "Retry Failed DNS Lookups" => {
            job_scheduler::enqueue(
                state,
                TaskSpec {
                    kind: TaskKind::DnsRetry,
                    target: BatchTarget::DEFAULT,
                    endpoint: None,
                    label: label.to_string(),
                },
            );
        }
        "Update Geo Data" => crate::ops::geodata::refresh_geo(state),
        "Compact Duplicate Endpoints" => {
            job_scheduler::enqueue(
                state,
                TaskSpec {
                    kind: TaskKind::Compact,
                    target: BatchTarget::DEFAULT,
                    endpoint: None,
                    label: label.to_string(),
                },
            );
        }
        "Stop Testing" => job_scheduler::stop(state),
        "Clear All Stats" if !job_scheduler::is_busy(state) => {
            state.confirmation = Some(crate::ConfirmAction::ClearStats);
        }
        _ => {}
    }
}

/// Whether a test-menu action is greyed out.
fn menu_item_disabled(state: &AppState, label: &str) -> bool {
    match label {
        "Stop Testing" => !job_scheduler::is_busy(state),
        "Remove Bad Servers" | "Clear All Stats" => job_scheduler::is_busy(state),
        _ => false,
    }
}

fn render_speed_test_menu(frame: &mut Frame, area: Rect, state: &AppState) {
    let theme = state.theme();
    let selected = match &state.mode {
        crate::AppMode::SpeedTestMenu { selected } => *selected,
        _ => return,
    };
    let target = current_batch_target(state);
    frame.render_widget(ratatui::widgets::Clear, area);
    let mut lines: Vec<Line> = Vec::new();
    let compact_target = selected >= 9;
    if compact_target {
        let domain = match target.domain() {
            LinkDomain::Active => "Active",
            LinkDomain::Purgatory => "Purgatory",
            LinkDomain::All => "All",
        };
        lines.push(Line::from(Span::styled(
            format!(
                "Target: {domain} · {}/7 states  (↑ to edit)",
                target.states().bits().count_ones()
            ),
            ThemeStyles::hint(theme),
        )));
    }
    for (i, item) in SPEED_TEST_MENU_ITEMS.iter().enumerate() {
        if compact_target && i < 8 {
            continue;
        }
        let prefix = if i == selected { "► " } else { "  " };
        let (text, disabled) = match item {
            SpeedTestMenuItem::Domain => {
                let mark = |d: LinkDomain, label: &str| {
                    if target.domain() == d {
                        format!("[{label}]")
                    } else {
                        format!(" {label} ")
                    }
                };
                (
                    format!(
                        "{prefix}Domain: {} {} {}",
                        mark(LinkDomain::Active, "Active"),
                        mark(LinkDomain::Purgatory, "Purgatory"),
                        mark(LinkDomain::All, "All")
                    ),
                    false,
                )
            }
            SpeedTestMenuItem::State(kind) => {
                let label = TARGET_STATES
                    .iter()
                    .find(|(state, _)| state == kind)
                    .map_or("", |(_, label)| *label);
                (
                    format!(
                        "{prefix}[{}] {label}",
                        if target.states().contains(kind.mask()) {
                            "x"
                        } else {
                            " "
                        }
                    ),
                    false,
                )
            }
            SpeedTestMenuItem::Group(name) => (format!("── {name} ──"), false),
            SpeedTestMenuItem::Action(label) => {
                (format!("{prefix}{label}"), menu_item_disabled(state, label))
            }
        };
        let style = if i == selected {
            ThemeStyles::table_row_selected(theme)
        } else if matches!(item, SpeedTestMenuItem::Group(_)) {
            ThemeStyles::container_title(theme)
        } else if matches!(item, SpeedTestMenuItem::Action("Clear All Stats")) {
            ThemeStyles::error(theme)
        } else if disabled {
            ThemeStyles::hint(theme)
        } else {
            ThemeStyles::footer_value(theme)
        };
        lines.push(Line::from(Span::styled(text, style)));
    }
    lines.push(Line::from(Span::styled(
        if compact_target {
            "↑ target · Enter run · s save · r reset · Esc close"
        } else {
            "Space toggle · ←/→ domain · s save · r reset · Esc close"
        },
        ThemeStyles::hint(theme),
    )));
    let popup_width = 56u16.min(area.width.saturating_sub(4));
    let popup_height = (lines.len() as u16 + 2).min(area.height.saturating_sub(4));
    let para = Paragraph::new(lines).alignment(Alignment::Left);
    let sized = KnownSizeWrapper::new(para, popup_width as usize, popup_height as usize);
    let popup = Popup::new(sized)
        .title(" Tests ")
        .border_set(ratatui::symbols::border::ROUNDED)
        .style(ThemeStyles::dialog(theme));
    frame.render_widget(popup, area);
}
pub fn render_placeholder_screen(
    frame: &mut Frame,
    area: Rect,
    name: &str,
    theme: &opaline::Theme,
) {
    let text = format!("{name} — Coming Soon");
    let paragraph = Paragraph::new(text)
        .style(ThemeStyles::hint(theme))
        .block(Block::default().title(name).borders(Borders::ALL));
    frame.render_widget(paragraph, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A Windows console reports a key-up record for every keypress, and
    /// crossterm maps it to `KeyEventKind::Release` — dispatching every
    /// `Event::Key` applied each press twice there, and doubled every character
    /// of a paste (injected as key records). Unix terminals report only
    /// `Press`.
    #[tokio::test]
    async fn a_key_up_record_does_not_repeat_the_action() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let f1 = |kind| {
            Event::Key(KeyEvent::new_with_kind(
                KeyCode::F(1),
                KeyModifiers::NONE,
                kind,
            ))
        };

        // One keypress is one action, whatever the platform reports around it.
        assert!(!state.actions_compact);
        handle_event(&f1(KeyEventKind::Press), &mut state).await;
        handle_event(&f1(KeyEventKind::Release), &mut state).await;
        assert!(state.actions_compact, "key-up must not undo the press");

        // …and two presses are still two actions.
        handle_event(&f1(KeyEventKind::Press), &mut state).await;
        handle_event(&f1(KeyEventKind::Release), &mut state).await;
        assert!(!state.actions_compact);
    }

    /// A Ctrl chord can arrive as a bare C0 control character with no
    /// `CONTROL` modifier instead of `Char(letter)` + `CONTROL`. `Ctrl+E` is the
    /// documented export door (`tui-manual.md`), so the chord must reach the
    /// dispatch as `Char('e')` + `CONTROL` — otherwise no export popup opens.
    ///
    /// The table drives both spellings of the same chord. Without the
    /// normalization the control-character row falls through the whole match to
    /// `_ => {}` and leaves the mode on `List`.
    #[rstest]
    #[case::ctrl_e_as_letter(KeyCode::Char('e'), KeyModifiers::CONTROL)]
    #[case::ctrl_e_as_control_char(KeyCode::Char('\x05'), KeyModifiers::NONE)]
    #[tokio::test]
    async fn a_control_char_still_opens_the_export_popup(
        #[case] code: KeyCode,
        #[case] mods: KeyModifiers,
    ) {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        assert!(
            state.profiles_active(),
            "the export door is Profiles-tab-scoped"
        );

        handle_event(&Event::Key(KeyEvent::new(code, mods)), &mut state).await;

        assert!(
            matches!(state.mode, crate::AppMode::ExportScope { .. }),
            "{code:?} + {mods:?} must reach the dispatch as Ctrl+E and open the export popup"
        );
    }

    /// Every `ConfirmAction` variant must have prompt text, and the stack must
    /// yield exactly ONE confirmation overlay.
    ///
    /// The text used to live in three places (here, the Logs pane renderer, and
    /// the profiles renderer). A Logs `Del` renders while the profiles pane is
    /// also drawing, so two owners drew the SAME confirmation twice, offset,
    /// with different wording. A variant with no arm here would render nothing
    /// at all, which is the other half of the same defect.
    #[tokio::test]
    async fn every_confirmation_has_exactly_one_prompt() {
        use crate::ConfirmAction;

        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let variants = [
            ConfirmAction::Quit,
            ConfirmAction::ClearStats,
            ConfirmAction::DiscardSettings,
            ConfirmAction::ClearLogs,
            ConfirmAction::PurgeLogsDatabase,
            ConfirmAction::DeleteProfile(1),
            ConfirmAction::DeleteProfiles(vec![1, 2]),
            ConfirmAction::DeleteGroup("g".to_string()),
            ConfirmAction::ClearGroup("g".to_string()),
        ];
        for action in variants {
            state.confirmation = Some(action.clone());
            // The overlay stack carries the confirmation exactly once…
            let kinds = overlay_stack(&state);
            assert_eq!(
                kinds
                    .iter()
                    .filter(|k| **k == OverlayKind::Confirmation)
                    .count(),
                1,
                "one confirmation overlay for {action:?}"
            );
            // …and it resolves to prompt text (a missing arm would draw none).
            let text = confirmation_text(&state).unwrap_or_default();
            assert!(
                text.contains("(y/N)"),
                "{action:?} must render a prompt, got {text:?}"
            );
        }
    }

    /// The pane-2 scroll arm must not swallow `Alt+↑/↓`.
    ///
    /// The arm sits BEFORE the resize arm in `handle_key` and returned early on
    /// any of the six scroll keys, so `Alt+Up` scrolled the native ring instead
    /// of resizing pane 2 — a live defect (spec D26). The test drives both keys
    /// from the `Metrics` tab with pane 2 focused and asserts the resize moves
    /// `pane2_height` while the ring's scroll offset is untouched.
    #[tokio::test]
    async fn alt_arrows_resize_pane2_instead_of_scrolling_the_ring() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.focused_pane = crate::FocusedPane::Pane2;
        state.pane2_tab = crate::Pane2Tab::Metrics;
        state.mode = crate::AppMode::List;
        state.term_height.set(30);

        // A non-zero ring so a scroll would be observable.
        for i in 0..12u64 {
            state
                .native_activity
                .entries
                .push_back(crate::NativeActivityEntry {
                    conn_id: i,
                    opened_ms: 0,
                    kind: leas_native::telemetry::TraceKind::Tcp,
                    dest: format!("10.0.0.{i}:443"),
                    protocol: String::new(),
                    transport: String::new(),
                    security: leas_native::telemetry::TraceSecurity::Plain,
                    up: 0,
                    down: 0,
                    closed: false,
                    duration_ms: 0,
                    error: None,
                });
        }
        crate::ui::native_activity::reset_scroll();

        let before = state.pane2_rows();
        let scroll_before =
            crate::ui::native_activity::scroll_offset(state.native_activity.entries.len());

        let alt_up = Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::ALT));
        handle_event(&alt_up, &mut state).await;

        assert_eq!(
            state.pane2_height,
            before.saturating_sub(2).max(3),
            "Alt+Up must resize pane 2, not scroll the ring"
        );
        assert_eq!(
            crate::ui::native_activity::scroll_offset(state.native_activity.entries.len()),
            scroll_before,
            "Alt+Up must not move the ring's scroll offset"
        );

        // The plain key still scrolls: the arm's exclusion is ALT-only.
        let plain_up = Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        handle_event(&plain_up, &mut state).await;
        assert_eq!(
            crate::ui::native_activity::scroll_offset(state.native_activity.entries.len()),
            scroll_before.saturating_add(1),
            "plain Up still scrolls the ring"
        );
    }

    /// 118: `Alt+↑/↓` must resize pane 2 on EVERY pane-2 tab. Details and
    /// Tasks matched the chord in their own scroll arms and returned before
    /// the resize arm, so the gesture was dead on the default tab.
    #[tokio::test]
    async fn alt_arrows_resize_pane2_on_every_tab() {
        for tab in [
            crate::Pane2Tab::Details,
            crate::Pane2Tab::Tasks,
            crate::Pane2Tab::Metrics,
        ] {
            let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
            state.focused_pane = crate::FocusedPane::Pane2;
            state.pane2_tab = tab;
            state.mode = crate::AppMode::List;
            state.term_height.set(60);
            state.details_total_lines.set(100);
            state.details_viewport_rows.set(10);
            if matches!(tab, crate::Pane2Tab::Tasks) {
                for label in ["a", "b"] {
                    state.task_queue.push_back(TaskSpec {
                        kind: TaskKind::FastTest,
                        target: BatchTarget::DEFAULT,
                        endpoint: None,
                        label: label.to_string(),
                    });
                }
            }

            let before = state.pane2_rows();
            let alt_up = Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::ALT));
            handle_event(&alt_up, &mut state).await;
            assert_eq!(
                state.pane2_height,
                before.saturating_sub(2).max(3),
                "{tab:?}: Alt+Up must resize pane 2"
            );

            let alt_down = Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::ALT));
            handle_event(&alt_down, &mut state).await;
            assert_eq!(state.pane2_height, before, "{tab:?}: Alt+Down resizes back");

            // The plain key still belongs to the tab's own handler.
            handle_event(
                &Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)),
                &mut state,
            )
            .await;
            assert_eq!(
                state.pane2_height, before,
                "{tab:?}: plain Down must not resize"
            );
            match tab {
                crate::Pane2Tab::Details => assert_eq!(
                    state.details_scroll, 1,
                    "{tab:?}: plain Down still scrolls the facts"
                ),
                crate::Pane2Tab::Tasks => assert_eq!(
                    state.tasks_cursor, 1,
                    "{tab:?}: plain Down still moves the queue cursor"
                ),
                crate::Pane2Tab::Metrics => {}
            }
        }
    }

    /// The menu's disabled law (spec D45): `Stop Testing` is enabled exactly
    /// when the scheduler is busy, and the two destructive one-shots are the
    /// inverse — immediate, but never alongside a job.
    #[tokio::test]
    async fn menu_items_are_disabled_by_the_scheduler_busy_state() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;

        assert!(
            menu_item_disabled(&state, "Stop Testing"),
            "idle: nothing to stop"
        );
        assert!(
            !menu_item_disabled(&state, "Remove Bad Servers"),
            "idle: the destructive one-shot is available"
        );
        assert!(!menu_item_disabled(&state, "Clear All Stats"));
        assert!(
            !menu_item_disabled(&state, "Real Test (New)"),
            "schedulable items are never disabled by the busy state"
        );

        crate::ops::job_scheduler::enqueue(
            &mut state,
            TaskSpec {
                kind: TaskKind::RealTest,
                target: BatchTarget::DEFAULT,
                endpoint: None,
                label: "Real Test (New)".to_string(),
            },
        );

        assert!(
            !menu_item_disabled(&state, "Stop Testing"),
            "busy: there is something to stop"
        );
        assert!(
            menu_item_disabled(&state, "Remove Bad Servers"),
            "busy: a destructive one-shot must not run alongside a job"
        );
        assert!(menu_item_disabled(&state, "Clear All Stats"));
    }

    /// `Ctrl+V` must reach the subscription form's URL field.
    ///
    /// crossterm's Windows backend has no bracketed-paste path at all
    /// (`event/sys/windows/parse.rs` never emits `Event::Paste`), so `Ctrl+V`
    /// reading the clipboard is the only paste door there. The key used to be
    /// gated to the Profiles tab, which is why adding a subscription forced
    /// typing the URL by hand.
    #[tokio::test]
    async fn ctrl_v_pastes_into_the_subscription_url_field() {
        let _clipboard =
            crate::ops::clipboard::set_test_clipboard("https://example.invalid/feed?token=abc");
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        // The group form is a full screen off the Sources tab; `a` is how the
        // real key path reaches it.
        state.pane1_tab = crate::Pane1Tab::Sources;
        crate::ops::subscriptions::start_add_group(&mut state);

        // The URL field is the second one. `Down` advances the group form's
        // own focus; `Tab` is consumed by the split's Tree level first.
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::CONTROL)),
            &mut state,
        )
        .await;

        let crate::AppMode::GroupForm {
            fields,
            focus_index,
            ..
        } = &state.mode
        else {
            panic!("the group form must still be open");
        };
        assert_eq!(*focus_index, 1, "the URL field must be the focused one");
        assert_eq!(
            fields[1].1, "https://example.invalid/feed?token=abc",
            "Ctrl+V must paste the clipboard into the focused URL field"
        );
    }

    /// `Ctrl+V` on the Profiles list still opens the import screen — the
    /// historical door, and the one the manual documents.
    #[tokio::test]
    async fn ctrl_v_on_profiles_still_opens_the_import_screen() {
        let _clipboard = crate::ops::clipboard::set_test_clipboard("vmess://eyJ2IjoiMiJ9");
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::CONTROL)),
            &mut state,
        )
        .await;

        assert!(
            matches!(state.mode, crate::AppMode::ImportUrl { .. }),
            "the Profiles-tab paste must still enter the import screen"
        );
    }

    /// 050: the search box is a text field, not a mode sink. `Ctrl+C` is the
    /// documented quit gesture on every screen, so it must fire there too; `q`
    /// is text while the field owns the keyboard; `Esc` leaves search.
    #[tokio::test]
    async fn ctrl_c_quits_from_the_search_box_while_q_types() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.search_focused = true;

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            &mut state,
        )
        .await;
        assert!(
            state.should_quit || state.confirmation.is_some(),
            "Ctrl+C must quit (or ask) from the search box"
        );
        assert!(state.search_query.is_empty(), "Ctrl+C must not type `c`");

        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.search_focused = true;
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert_eq!(state.search_query, "q", "`q` is text inside the field");
        assert!(
            !state.should_quit && state.confirmation.is_none(),
            "`q` must not quit while the search field is focused"
        );

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(!state.search_focused, "Esc leaves search");
        assert!(state.search_query.is_empty(), "Esc clears the query");
    }

    #[tokio::test]
    async fn search_slash_keeps_query_and_enter_applies_it() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.search_query = "www.example.com".to_string();

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(state.search_focused, "/ focuses the search field");
        assert_eq!(
            state.search_query, "www.example.com",
            "/ must edit the existing query instead of clearing it"
        );

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(!state.search_focused, "Enter applies and leaves search");
        assert_eq!(
            state.search_query, "www.example.com",
            "Enter keeps the applied filter"
        );
    }

    #[tokio::test]
    async fn search_ctrl_u_clears_and_esc_clears_while_focused() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.search_focused = true;
        state.search_query = "www.example.com".to_string();

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL)),
            &mut state,
        )
        .await;
        assert!(state.search_query.is_empty(), "Ctrl+U clears while typing");
        assert!(state.search_focused, "Ctrl+U keeps the field focused");

        state.search_query = "again".to_string();
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(!state.search_focused, "Esc leaves search");
        assert!(state.search_query.is_empty(), "Esc clears the query");
    }

    #[tokio::test]
    async fn search_ctrl_v_pastes_instead_of_importing() {
        let _clipboard = crate::ops::clipboard::set_test_clipboard("  www.example.com  ");
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.search_focused = true;

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::CONTROL)),
            &mut state,
        )
        .await;

        assert!(state.search_focused, "paste keeps the search field focused");
        assert_eq!(
            state.search_query, "www.example.com",
            "Ctrl+V must paste trimmed text into the focused search field"
        );
        assert!(
            matches!(state.mode, crate::AppMode::List),
            "paste in search must not open the import screen"
        );
    }

    #[tokio::test]
    async fn search_typing_arms_debounce_without_invalidating_filter() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.search_focused = true;
        state.filter_cache_valid.set(true);

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(
            state.filter_cache_valid.get(),
            "search typing must arm the debounce, not request an immediate reload"
        );
        assert!(
            state.profile_scope_reset,
            "search typing still resets the scope"
        );

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(state.search_query.is_empty(), "Esc clears the query");
        assert!(
            !state.filter_cache_valid.get(),
            "Esc clearing the query requests the immediate full-list reload"
        );
    }

    #[tokio::test]
    async fn search_debounce_action_waits_for_deadline_and_external_invalidation_wins() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let t0 = std::time::Instant::now();
        state.filter_cache_valid.set(true);
        state.arm_search_debounce_at(t0);

        assert_eq!(
            state.profile_reload_action(t0 + Duration::from_millis(119)),
            ProfileReloadAction::None,
            "before the deadline the loop must wait"
        );
        assert!(state.search_reload_due.is_some());

        state.filter_cache_valid.set(false);
        assert_eq!(
            state.profile_reload_action(t0),
            ProfileReloadAction::Immediate,
            "an external invalidation reloads immediately"
        );
        assert!(
            state.search_reload_due.is_none(),
            "the immediate path cancels a pending search deadline"
        );

        state.filter_cache_valid.set(true);
        state.arm_search_debounce_at(t0);
        assert_eq!(
            state.profile_reload_action(t0 + AppState::SEARCH_RELOAD_DEBOUNCE),
            ProfileReloadAction::Debounced,
            "the elapsed deadline triggers one debounced reload"
        );
        assert!(state.search_reload_due.is_none());
        assert_eq!(
            state.profile_reload_action(t0 + Duration::from_secs(1)),
            ProfileReloadAction::None,
            "the deadline fires once"
        );
    }

    #[tokio::test]
    async fn search_enter_flushes_and_esc_cancels_the_pending_deadline() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.filter_cache_valid.set(true);
        state.search_focused = true;
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(
            state.search_reload_due.is_some(),
            "typing arms the deadline"
        );

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert_eq!(
            state.profile_reload_action(std::time::Instant::now()),
            ProfileReloadAction::Debounced,
            "Enter flushes a pending search reload"
        );

        state.search_focused = true;
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(state.search_reload_due.is_some());
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(
            state.search_reload_due.is_none(),
            "Esc cancels the deadline"
        );
        assert!(
            !state.filter_cache_valid.get(),
            "Esc requests an immediate reload"
        );
    }

    #[tokio::test]
    async fn search_change_resets_stale_page_offset_and_scope_state() {
        let db = std::sync::Arc::new(leas_db::Database::in_memory().await.unwrap());
        let row = crate::ops::profiles::test_support::fake_row(1, "match.example", 1);
        let endpoint = row.endpoint.clone();
        let protocol = crate::ops::profiles::leas_db_helper::vless_protocol(100);
        let mut link = row.links[0].clone();
        link.last_seen_at = crate::ops::profiles::test_support::ts(0);
        db.upsert_endpoint(&endpoint).await.unwrap();
        db.upsert_protocol(&protocol).await.unwrap();
        db.upsert_link(&link).await.unwrap();

        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.db = db;
        state.purgatory_view = leas_linkstate::LinkDomain::All;
        state.page_offset = crate::ops::profiles::PROFILES_PAGE_SIZE;
        state.selected_index = 3;
        state.selected_sub = Some(1);
        state.multi_select.insert(9);
        state.search_focused = true;

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert_eq!(state.page_offset, 0, "search change resets the page offset");
        assert_eq!(state.selected_index, 0, "search change resets selection");
        assert_eq!(
            state.selected_sub, None,
            "search change resets sub-selection"
        );
        assert!(
            state.multi_select.is_empty(),
            "search change clears multi-select"
        );

        crate::ops::profiles::reload_profiles_preserving_selection(&mut state).await;
        assert_eq!(state.page_offset, 0);
        assert_eq!(
            state.endpoints.len(),
            1,
            "the matching row must not be hidden behind the stale offset"
        );
        assert_eq!(state.selected_profile_id(), Some(1));
    }

    #[tokio::test]
    async fn view_and_filter_close_reset_scope_state() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.page_offset = crate::ops::profiles::PROFILES_PAGE_SIZE;
        state.selected_index = 4;
        state.selected_sub = Some(1);
        state.multi_select.insert(7);

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert_eq!(state.page_offset, 0, "view change resets the page offset");
        assert_eq!(state.selected_index, 0, "view change resets selection");
        assert_eq!(state.selected_sub, None);
        assert!(
            state.multi_select.is_empty(),
            "view change clears multi-select"
        );

        crate::ui::filter::open(&mut state);
        state.page_offset = crate::ops::profiles::PROFILES_PAGE_SIZE;
        state.selected_index = 4;
        state.multi_select.insert(7);
        crate::ui::filter::handle_key(
            &KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut state,
        )
        .await;
        assert_eq!(state.page_offset, 0, "filter close resets the page offset");
        assert_eq!(state.selected_index, 0, "filter close resets selection");
        assert!(
            state.multi_select.is_empty(),
            "filter close clears multi-select"
        );
    }

    #[tokio::test]
    async fn help_from_tests_menu_is_contextual_and_restores_menu() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.mode = crate::AppMode::SpeedTestMenu { selected: 3 };
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(matches!(state.mode, crate::AppMode::Help));
        let rows = help_content(&state);
        assert!(
            rows.iter()
                .any(|(_, desc)| desc.contains("Run the selected action")),
            "the Tests menu help must be menu-specific: {rows:?}"
        );
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert!(
            matches!(state.mode, crate::AppMode::SpeedTestMenu { selected: 3 }),
            "closing help restores the Tests menu"
        );
    }

    #[tokio::test]
    async fn tests_menu_opens_with_compact_target_summary() {
        let states = crate::ops::profiles::test_support::test_state(Vec::new());
        let mut state = states.await;
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 40)).unwrap();
        terminal
            .draw(|frame| render_speed_test_menu(frame, frame.area(), &state))
            .unwrap();
        let buffer = terminal.backend().buffer();
        let area = *buffer.area();
        let text: String = (0..area.height)
            .map(|y| {
                (0..area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("Target:"), "target summary missing:\n{text}");
        assert!(text.contains("── Selected ──"), "groups missing:\n{text}");
        assert!(
            !text.contains("Domain:"),
            "target editor should be collapsed:\n{text}"
        );
    }

    /// 076: `End` stores a real offset, so `↑` keeps working, and `Down` parks
    /// at the last full page instead of overshooting into a blank pane.
    #[tokio::test]
    async fn details_scroll_is_clamped_on_every_mutation() {
        async fn press(state: &mut crate::AppState, code: KeyCode) {
            handle_event(&Event::Key(KeyEvent::new(code, KeyModifiers::NONE)), state).await;
        }

        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        state.focused_pane = crate::FocusedPane::Pane2;
        state.pane2_tab = crate::Pane2Tab::Details;
        state.details_total_lines.set(100);
        state.details_viewport_rows.set(10);

        press(&mut state, KeyCode::End).await;
        assert_eq!(
            state.details_scroll, 90,
            "End parks at the last full page (total - viewport)"
        );

        press(&mut state, KeyCode::Up).await;
        assert_eq!(state.details_scroll, 89, "Up must move after End");

        press(&mut state, KeyCode::Down).await;
        press(&mut state, KeyCode::Down).await;
        assert_eq!(
            state.details_scroll, 90,
            "Down past the bottom parks at the last page"
        );

        press(&mut state, KeyCode::Home).await;
        assert_eq!(state.details_scroll, 0);
        press(&mut state, KeyCode::PageDown).await;
        assert_eq!(state.details_scroll, 5, "PageDown moves one page");
    }

    /// 045/046: neither `c` nor `Ctrl+↑`/`Ctrl+↓` may report a profile
    /// mutation. The old handlers bumped `endpoints_gen` and logged success
    /// without touching the database.
    #[tokio::test]
    async fn c_and_ctrl_arrows_do_not_report_profile_mutations() {
        let rows = vec![crate::ops::profiles::test_support::fake_row(
            1,
            "a.example",
            1,
        )];
        let mut state = crate::ops::profiles::test_support::test_state(rows).await;
        let before = state.endpoints_gen;

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE)),
            &mut state,
        )
        .await;
        assert_eq!(state.endpoints_gen, before, "`c` must not claim a clone");

        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::CONTROL)),
            &mut state,
        )
        .await;
        handle_event(
            &Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::CONTROL)),
            &mut state,
        )
        .await;
        assert_eq!(
            state.endpoints_gen, before,
            "Ctrl+arrows must not claim a reorder"
        );
    }
}
