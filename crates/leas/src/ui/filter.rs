//! Page state-filter popup.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::{Alignment, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use tui_popup::{KnownSizeWrapper, Popup};

use leas_linkstate::{State, StateMask};

use crate::AppState;
use crate::ui::theme::ThemeStyles;

const STATES: [(State, &str); 7] = [
    (State::Alive, "Alive"),
    (State::Degraded, "Degraded"),
    (State::TransportOnly, "Transport only"),
    (State::Unverified, "New / unverified"),
    (State::Failed, "Failed"),
    (State::Unresolved, "Unresolved"),
    (State::Untestable, "Untestable [n-a]"),
];

const fn page_bits(state: &AppState) -> &u8 {
    match state.purgatory_view {
        leas_db::models::LinkDomain::Active => &state.config.filters.active_states,
        leas_db::models::LinkDomain::Purgatory => &state.config.filters.purgatory_states,
        leas_db::models::LinkDomain::All => &state.config.filters.all_states,
    }
}

const fn page_bits_mut(state: &mut AppState) -> &mut u8 {
    match state.purgatory_view {
        leas_db::models::LinkDomain::Active => &mut state.config.filters.active_states,
        leas_db::models::LinkDomain::Purgatory => &mut state.config.filters.purgatory_states,
        leas_db::models::LinkDomain::All => &mut state.config.filters.all_states,
    }
}

const fn default_bits(state: &AppState) -> u8 {
    match state.purgatory_view {
        leas_db::models::LinkDomain::Active => 0b0000_1011,
        leas_db::models::LinkDomain::Purgatory | leas_db::models::LinkDomain::All => 0b0111_1111,
    }
}

fn toggle(mask: StateMask, state: State) -> StateMask {
    let bit = state.mask();
    if mask.contains(bit) {
        mask & !bit
    } else {
        mask | bit
    }
}

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    let crate::AppMode::FilterPopup { selected } = state.mode else {
        return;
    };
    let theme = state.theme();
    let page = StateMask::from_bits_truncate(*page_bits(state));
    let mut lines = Vec::new();
    for (i, (kind, label)) in STATES.iter().enumerate() {
        let on = page.contains(kind.mask());
        let prefix = if i == selected { "► " } else { "  " };
        let style = if i == selected {
            ThemeStyles::table_row_selected(theme)
        } else {
            ThemeStyles::footer_value(theme)
        };
        lines.push(Line::from(Span::styled(
            format!("{prefix}[{}] {label}", if on { "x" } else { " " }),
            style,
        )));
    }
    let all_index = STATES.len();
    let all_on = page == StateMask::ALL;
    let prefix = if all_index == selected { "► " } else { "  " };
    lines.push(Line::from(Span::styled(
        format!("{prefix}[{}] All", if all_on { "x" } else { " " }),
        if all_index == selected {
            ThemeStyles::table_row_selected(theme)
        } else {
            ThemeStyles::footer_value(theme)
        },
    )));
    lines.push(Line::from(Span::styled(
        " Space toggle · s save · r reset · Esc close",
        ThemeStyles::hint(theme),
    )));
    let rows = lines.len();
    let width = 46u16.min(area.width.saturating_sub(4));
    let height = (rows as u16 + 2).min(area.height.saturating_sub(4));
    let para = Paragraph::new(lines).alignment(Alignment::Left);
    let sized = KnownSizeWrapper::new(para, width as usize, height as usize);
    let popup = Popup::new(sized)
        .title(" Page filter ")
        .border_set(ratatui::symbols::border::ROUNDED)
        .style(ThemeStyles::dialog(theme));
    frame.render_widget(popup, area);
}

pub async fn handle_key(key: &KeyEvent, state: &mut AppState) {
    let crate::AppMode::FilterPopup { selected } = state.mode else {
        return;
    };
    let mut selected = selected;
    let row_count = STATES.len() + 1;
    match key.code {
        KeyCode::Up => selected = selected.saturating_sub(1),
        KeyCode::Down => selected = (selected + 1).min(row_count.saturating_sub(1)),
        KeyCode::Esc | KeyCode::Enter => {
            state.mode = crate::AppMode::List;
            state.begin_profile_scope_change();
            state.reload_profiles().await;
            return;
        }
        KeyCode::Char('s') => {
            if let Err(error) = state.config.save() {
                state.log_trace("error", "tui::ui", &format!("filter save: {error}"));
            }
        }
        KeyCode::Char('r') => *page_bits_mut(state) = default_bits(state),
        KeyCode::Char(' ') => {
            if selected < STATES.len() {
                let next = toggle(
                    StateMask::from_bits_truncate(*page_bits(state)),
                    STATES[selected].0,
                );
                if !next.is_empty() {
                    *page_bits_mut(state) = next.bits();
                }
            } else {
                *page_bits_mut(state) = if *page_bits(state) == StateMask::ALL.bits() {
                    default_bits(state)
                } else {
                    StateMask::ALL.bits()
                };
            }
        }
        _ => {}
    }
    state.mode = crate::AppMode::FilterPopup { selected };
}
