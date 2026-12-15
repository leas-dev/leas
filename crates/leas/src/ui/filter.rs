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

pub(crate) const fn page_bits(state: &AppState) -> &u8 {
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

fn persist_config(state: &mut AppState) {
    #[cfg(not(test))]
    if let Err(error) = state.config.save() {
        state.log_trace("error", "tui::ui", &format!("filter save: {error}"));
    }
    #[cfg(test)]
    let _ = &state;
}

pub fn open(state: &mut AppState) {
    state.mode = crate::AppMode::FilterPopup {
        selected: 0,
        pending: *page_bits(state),
    };
}

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    let crate::AppMode::FilterPopup { selected, pending } = state.mode else {
        return;
    };
    let theme = state.theme();
    let committed = *page_bits(state);
    let page = StateMask::from_bits_truncate(pending);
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
        " Space toggle · Enter apply · s save · r reset · Esc cancel",
        ThemeStyles::hint(theme),
    )));
    let rows = lines.len();
    frame.render_widget(ratatui::widgets::Clear, area);
    let width = 46u16.min(area.width.saturating_sub(4));
    let height = (rows as u16 + 2).min(area.height.saturating_sub(4));
    let para = Paragraph::new(lines).alignment(Alignment::Left);
    let sized = KnownSizeWrapper::new(para, width as usize, height as usize);
    let title = if pending == committed {
        " Page filter "
    } else {
        " Page filter * "
    };
    let popup = Popup::new(sized)
        .title(title)
        .border_set(ratatui::symbols::border::ROUNDED)
        .style(ThemeStyles::dialog(theme));
    frame.render_widget(popup, area);
}

pub async fn handle_key(key: &KeyEvent, state: &mut AppState) {
    let crate::AppMode::FilterPopup {
        selected,
        mut pending,
    } = state.mode
    else {
        return;
    };
    let mut selected = selected;
    let row_count = STATES.len() + 1;
    match key.code {
        KeyCode::Up => selected = selected.saturating_sub(1),
        KeyCode::Down => selected = (selected + 1).min(row_count.saturating_sub(1)),
        KeyCode::Esc => {
            state.mode = crate::AppMode::List;
            return;
        }
        KeyCode::Enter => {
            if pending != *page_bits(state) {
                *page_bits_mut(state) = pending;
                persist_config(state);
            }
            state.mode = crate::AppMode::List;
            state.begin_profile_scope_change();
            state.reload_profiles().await;
            return;
        }
        KeyCode::Char('s') => {
            *page_bits_mut(state) = pending;
            persist_config(state);
            state.begin_profile_scope_change();
            state.reload_profiles().await;
        }
        KeyCode::Char('r') => pending = default_bits(state),
        KeyCode::Char(' ') => {
            if selected < STATES.len() {
                let next = toggle(StateMask::from_bits_truncate(pending), STATES[selected].0);
                if !next.is_empty() {
                    pending = next.bits();
                }
            } else {
                pending = if pending == StateMask::ALL.bits() {
                    default_bits(state)
                } else {
                    StateMask::ALL.bits()
                };
            }
        }
        _ => {}
    }
    state.mode = crate::AppMode::FilterPopup { selected, pending };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[tokio::test]
    async fn esc_discards_pending_edits_and_enter_commits_them() {
        let mut state = crate::ops::profiles::test_support::test_state(Vec::new()).await;
        let committed = *page_bits(&state);
        open(&mut state);
        let space = KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE);
        handle_key(&space, &mut state).await;
        let pending = match state.mode {
            crate::AppMode::FilterPopup { pending, .. } => pending,
            _ => panic!("filter popup closed"),
        };
        assert_ne!(pending, committed, "Space edits the pending mask");
        handle_key(&KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &mut state).await;
        assert!(matches!(state.mode, crate::AppMode::List));
        assert_eq!(*page_bits(&state), committed, "Esc leaves it untouched");

        open(&mut state);
        handle_key(&space, &mut state).await;
        let pending = match state.mode {
            crate::AppMode::FilterPopup { pending, .. } => pending,
            _ => panic!("filter popup closed"),
        };
        handle_key(
            &KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut state,
        )
        .await;
        assert!(matches!(state.mode, crate::AppMode::List));
        assert_eq!(
            *page_bits(&state),
            pending,
            "Enter commits the pending mask"
        );
    }
}
