pub mod app;
pub mod qr_view;
pub mod render;

use std::io;
use std::panic;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::error::Result;
use crate::ui::app::{App, EditField, Tab};
use crate::ui::render::render_app;

/// Guard ensuring raw mode and alternate screen are always restored on normal exit or unwind.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn install_panic_hook() {
    let default_hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        default_hook(info);
    }));
}

/// Runs the interactive terminal UI until the user quits cleanly.
pub fn run_tui() -> Result<()> {
    install_panic_hook();
    let _guard = TerminalGuard::enter()?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut app = App::new();

    while !app.should_quit {
        terminal.draw(|frame| render_app(frame, &app))?;

        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            handle_key(&mut app, key);
        }
    }

    terminal.show_cursor()?;
    Ok(())
}

fn handle_key(app: &mut App, key: KeyEvent) {
    // Ctrl-C always exits cleanly.
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    // Text-input mode captures printable characters (including q/r/1-5).
    if app.is_editing() {
        match key.code {
            KeyCode::Esc => {
                app.edit_field = EditField::None;
                app.set_status("Edit cancelled.", false);
            }
            KeyCode::Enter => app.commit_edit(),
            KeyCode::Backspace => {
                if let Some(buf) = app.active_edit_buffer_mut() {
                    buf.pop();
                }
            }
            KeyCode::Char(c) => {
                if let Some(buf) = app.active_edit_buffer_mut() {
                    buf.push(c);
                }
            }
            _ => {}
        }
        return;
    }

    // Global navigation keys when not editing a field.
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => {
            app.should_quit = true;
            return;
        }
        KeyCode::Tab => {
            app.switch_tab(app.active_tab.next());
            return;
        }
        KeyCode::BackTab => {
            app.switch_tab(app.active_tab.prev());
            return;
        }
        KeyCode::Char('1') => {
            app.switch_tab(Tab::Generate);
            return;
        }
        KeyCode::Char('2') => {
            app.switch_tab(Tab::Recover);
            return;
        }
        KeyCode::Char('3') => {
            app.switch_tab(Tab::Derive);
            return;
        }
        KeyCode::Char('4') => {
            app.switch_tab(Tab::Qr);
            return;
        }
        KeyCode::Char('5') => {
            app.switch_tab(Tab::Settings);
            return;
        }
        KeyCode::Char('r') => {
            app.toggle_reveal();
            return;
        }
        _ => {}
    }

    match app.active_tab {
        Tab::Generate => match key.code {
            KeyCode::Char('g') | KeyCode::Enter => app.generate_new(),
            KeyCode::Char('w') | KeyCode::Right => app.word_count = app.word_count.next(),
            KeyCode::Left => app.word_count = app.word_count.prev(),
            KeyCode::Char('m') => app.entropy_mode = app.entropy_mode.next(),
            KeyCode::Char('e') => {
                app.edit_field = EditField::UserEntropy;
                app.set_status("Editing user entropy input...", false);
            }
            KeyCode::Char('p') => {
                app.edit_field = EditField::Passphrase;
                app.set_status("Editing BIP39 passphrase (masked)...", false);
            }
            _ => {}
        },
        Tab::Recover => match key.code {
            KeyCode::Char('e') => {
                app.edit_field = EditField::RecoverMnemonic;
                app.set_status("Editing recovery mnemonic...", false);
            }
            KeyCode::Char('p') => {
                app.edit_field = EditField::Passphrase;
                app.set_status("Editing BIP39 passphrase (masked)...", false);
            }
            KeyCode::Enter => app.recover_from_input(),
            _ => {}
        },
        Tab::Derive => match key.code {
            KeyCode::Char('c') | KeyCode::Right => {
                app.coin_profile = app.coin_profile.next();
                app.use_custom_path = false;
                app.rederive();
            }
            KeyCode::Left => {
                app.coin_profile = app.coin_profile.prev();
                app.use_custom_path = false;
                app.rederive();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(ref b) = app.derived
                    && !b.entries.is_empty()
                {
                    app.selected_row = (app.selected_row + 1) % b.entries.len();
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(ref b) = app.derived
                    && !b.entries.is_empty()
                {
                    app.selected_row = (app.selected_row + b.entries.len() - 1) % b.entries.len();
                }
            }
            KeyCode::Char('a') => {
                app.account = app.account.saturating_add(1);
                app.rederive();
            }
            KeyCode::Char('A') => {
                app.account = app.account.saturating_sub(1);
                app.rederive();
            }
            KeyCode::Char('b') => {
                app.change = u32::from(app.change == 0);
                app.rederive();
            }
            KeyCode::Char('+') | KeyCode::Char('=') | KeyCode::Char(']') => {
                app.start_index = app.start_index.saturating_add(1);
                app.rederive();
            }
            KeyCode::Char('-') | KeyCode::Char('[') => {
                app.start_index = app.start_index.saturating_sub(1);
                app.rederive();
            }
            KeyCode::Char('s') => app.step_batch_size(),
            KeyCode::Char('u') => {
                app.edit_field = EditField::CustomPath;
                app.set_status("Editing custom BIP32/SLIP-0010 path...", false);
            }
            KeyCode::Char('x') => {
                app.use_custom_path = false;
                app.rederive();
                app.set_status("Reset to preset derivation path.", false);
            }
            KeyCode::Enter => app.switch_tab(Tab::Qr),
            _ => {}
        },
        Tab::Qr => match key.code {
            KeyCode::Char('t') | KeyCode::Right => app.qr_target = app.qr_target.next(),
            KeyCode::Left => app.qr_target = app.qr_target.prev(),
            _ => {}
        },
        Tab::Settings => match key.code {
            KeyCode::Char('m') => {
                app.auto_mask_on_tab_switch = !app.auto_mask_on_tab_switch;
            }
            KeyCode::Char('w') => {
                app.show_wif_column = !app.show_wif_column;
            }
            KeyCode::Char('z') => {
                app.qr_quiet_zone_modules = match app.qr_quiet_zone_modules {
                    2 => 4,
                    _ => 2,
                };
            }
            KeyCode::Char('c') | KeyCode::Enter => app.clear_session(),
            _ => {}
        },
    }
}
