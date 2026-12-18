//! Pane-2 `Tasks` tab (spec §14).
//!
//! The job queue: the running task's progress bar on top, the queued tasks
//! below (earliest first). The running task is the bar's label, NOT a list row
//! — so its progress is never drawn twice (spec D38).

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{LineGauge, Paragraph};

use crate::AppState;
use crate::ui::theme::ThemeStyles;

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    if area.height < 4 || area.width < 20 {
        // Too small for a bar + a queue: show the bar's state as a hint.
        let theme = state.theme();
        let mut buffer = crate::ui::FmtBuf::<160>::default();
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                bar_idle_label(state, &mut buffer),
                ThemeStyles::hint(theme),
            ))),
            area,
        );
        return;
    }
    let theme = state.theme();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // metrics line
            Constraint::Length(1), // gauge line
            Constraint::Min(1),    // queue
        ])
        .split(area);
    render_metrics(frame, rows[0], state, theme);
    render_gauge(frame, rows[1], state, theme);
    render_queue(frame, rows[2], state, theme);
}

/// Metrics line: task name, counters, ETA — full width, never overlapped by
/// the gauge below it.
fn render_metrics(frame: &mut Frame, area: Rect, state: &AppState, theme: &opaline::Theme) {
    let mut buffer = crate::ui::FmtBuf::<160>::default();
    let text = metrics_text(state, &mut buffer);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            text,
            ThemeStyles::footer_value(theme),
        ))),
        area,
    );
}

/// Gauge line: bare bar + thumb, full width, no label.
fn render_gauge(frame: &mut Frame, area: Rect, state: &AppState, theme: &opaline::Theme) {
    let ratio = gauge_ratio(state);
    let gauge = LineGauge::default()
        .ratio(ratio.clamp(0.0, 1.0))
        .label(Line::from(""))
        .filled_symbol("━")
        .unfilled_symbol("─")
        .filled_style(ThemeStyles::progress_fill(theme))
        .unfilled_style(ThemeStyles::progress_bar(theme));
    frame.render_widget(gauge, area);

    let fill = (f64::from(area.width) * ratio).floor() as u16;
    let thumb_x = area.x + fill;
    if thumb_x < area.x + area.width && ratio > 0.0 && ratio < 1.0 {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "●",
                ThemeStyles::progress_fill(theme),
            ))),
            Rect::new(thumb_x, area.y, 1, 1),
        );
    }
}

/// The metrics line text: `<label> <done>/<total> <eta>` or the idle/paused hint.
fn metrics_text<'a>(state: &AppState, buffer: &'a mut crate::ui::FmtBuf<160>) -> &'a str {
    let idle = state.running_task.is_none();
    let metrics = running_meters(state);
    metrics_text_inner(state, idle, metrics, buffer)
}

fn metrics_text_inner<'a>(
    state: &AppState,
    idle: bool,
    (done, total, rate_milli): (u32, u32, u32),
    buffer: &'a mut crate::ui::FmtBuf<160>,
) -> &'a str {
    if idle {
        return bar_idle_label(state, buffer);
    }
    let Some(spec) = &state.running_task else {
        return buffer.put(format_args!(""));
    };
    if total == 0 {
        return buffer.put(format_args!("{} …", spec.label));
    }
    if done >= total || rate_milli == 0 {
        return buffer.put(format_args!("{} {done}/{total}", spec.label));
    }
    let remaining = u64::from(total - done) * 1000 / u64::from(rate_milli);
    let mut eta_buf = crate::ui::FmtBuf::<32>::default();
    let eta = eta_buf.put(format_args!(
        "{}",
        crate::ui::widgets::progress::format_eta(Some(remaining))
    ));
    buffer.put(format_args!("{} {done}/{total} {eta}", spec.label))
}

/// Fill ratio for the gauge (0.0–1.0).
fn gauge_ratio(state: &AppState) -> f64 {
    if state.running_task.is_none() {
        return 0.0;
    }
    let (done, total, _) = running_meters(state);
    if total == 0 {
        0.0
    } else {
        f64::from(done.min(total)) / f64::from(total)
    }
}

/// The bar's label when nothing is running (spec D47).
fn bar_idle_label<'a>(state: &AppState, buffer: &'a mut crate::ui::FmtBuf<160>) -> &'a str {
    if state.scheduler_paused {
        buffer.put(format_args!(
            "paused — {} queued, press r to resume",
            state.task_queue.len()
        ))
    } else if state.task_queue.is_empty() {
        "no tasks — pick one from the Tests menu"
    } else {
        "queued: "
    }
}

/// The running task's `(done, total, rate_milli)`, read from the slot its kind
/// sets.
fn running_meters(state: &AppState) -> (u32, u32, u32) {
    use std::sync::atomic::Ordering::Relaxed;
    if let Some(m) = &state.batch_progress {
        return (
            m.main.done.load(Relaxed),
            m.main.total.load(Relaxed),
            m.main.rate_milli.load(Relaxed),
        );
    }
    if let Some(m) = &state.fill_progress {
        return (
            m.look.done.load(Relaxed),
            m.look.total.load(Relaxed),
            m.look.rate_milli.load(Relaxed),
        );
    }
    if let Some(m) = &state.maint_progress {
        let name = (
            m.name.done.load(Relaxed),
            m.name.total.load(Relaxed),
            m.name.rate_milli.load(Relaxed),
        );
        let comp = (
            m.comp.done.load(Relaxed),
            m.comp.total.load(Relaxed),
            m.comp.rate_milli.load(Relaxed),
        );
        return match (name.1, comp.1) {
            (0, 0) => name,
            (0, _) => comp,
            _ => name,
        };
    }
    (0, 0, 0)
}

/// The queue list: the queued tasks only, earliest first.
///
/// The cursor moves with `↑↓` and the list scrolls to keep it visible (the
/// Profiles-table convention). The running task is NOT a row.
fn render_queue(frame: &mut Frame, area: Rect, state: &AppState, theme: &opaline::Theme) {
    let total = state.task_queue.len();
    let cursor = state.tasks_cursor.min(total.saturating_sub(1));

    // Scroll so the cursor is visible. The footer only exists in the overflow
    // case, and it must be reserved from the same budget: `Paragraph` clips
    // from the bottom, so an unreserved footer is never painted (issue 049).
    let footer = total > area.height as usize;
    let visible_rows = (area.height as usize).saturating_sub(usize::from(footer));
    let offset = if total <= visible_rows {
        0
    } else if cursor >= visible_rows {
        cursor + 1 - visible_rows
    } else {
        0
    };

    let mut footer_buf = crate::ui::FmtBuf::<64>::default();
    let mut lines: Vec<Line<'_>> = Vec::with_capacity(visible_rows + usize::from(footer));
    if total == 0 {
        lines.push(Line::from(Span::styled(
            "  queue empty",
            ThemeStyles::hint(theme),
        )));
    }
    for (i, task) in state
        .task_queue
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible_rows)
    {
        let marker = if i == cursor { "► " } else { "  " };
        let style = if i == cursor {
            ThemeStyles::table_row_selected(theme)
        } else {
            ThemeStyles::footer_value(theme)
        };
        lines.push(Line::from(Span::styled(
            format!("{marker}{}", task.label),
            style,
        )));
    }
    if footer {
        let footer_text = footer_buf.put(format_args!(
            "  ↑↓ scroll — rows {}-{} of {total}",
            offset + 1,
            (offset + visible_rows).min(total)
        ));
        lines.push(Line::from(Span::styled(
            footer_text,
            ThemeStyles::hint(theme),
        )));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::job_scheduler::{TaskKind, TaskSpec};
    use leas_linkstate::BatchTarget;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen_text(terminal: &Terminal<TestBackend>) -> String {
        let buffer = terminal.backend().buffer();
        let area = *buffer.area();
        (0..area.height)
            .map(|y| {
                (0..area.width)
                    .map(|x| buffer[(x, y)].symbol().to_string())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The footer exists only in the overflow case; when it does, its row is
    /// part of the pane budget or `Paragraph` clips it away (issue 049).
    #[tokio::test]
    async fn the_scroll_footer_renders_when_the_queue_overflows() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        for i in 0..10 {
            state.task_queue.push_back(TaskSpec {
                kind: TaskKind::FastTest,
                target: BatchTarget::DEFAULT,
                endpoint: None,
                label: format!("task {i}"),
            });
        }
        let mut terminal = Terminal::new(TestBackend::new(60, 5)).expect("terminal");
        terminal
            .draw(|frame| render(frame, frame.area(), &state))
            .expect("draw");
        let text = screen_text(&terminal);
        assert!(
            text.contains("rows 1-2 of 10"),
            "the footer must survive the pane budget:\n{text}"
        );
    }
}
