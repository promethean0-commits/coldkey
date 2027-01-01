use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs, Wrap};

use crate::crypto::secret::SecretString;
use crate::ui::app::{App, EditField, Tab};
use crate::ui::qr_view::render_qr_tab;

pub fn render_app(frame: &mut Frame, app: &App) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header + tabs + OFFLINE badge
            Constraint::Min(10),   // Active tab body
            Constraint::Length(3), // Status + keybindings footer
        ])
        .split(frame.area());

    render_header(frame, root[0], app);

    match app.active_tab {
        Tab::Generate => render_generate(frame, root[1], app),
        Tab::Recover => render_recover(frame, root[1], app),
        Tab::Derive => render_derive(frame, root[1], app),
        Tab::Qr => render_qr_tab(frame, root[1], app),
        Tab::Settings => render_settings(frame, root[1], app),
    }

    render_footer(frame, root[2], app);
}

fn render_header(frame: &mut Frame, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(14), // App title
            Constraint::Min(40),    // Tabs
            Constraint::Length(20), // OFFLINE / NO-NET badge
        ])
        .split(area);

    let title = Paragraph::new(Line::from(Span::styled(
        " COLDKEY",
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )))
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(title, cols[0]);

    let titles: Vec<Line> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
    let selected = Tab::ALL
        .iter()
        .position(|t| *t == app.active_tab)
        .unwrap_or(0);
    let tabs = Tabs::new(titles)
        .select(selected)
        .block(Block::default().borders(Borders::ALL))
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, cols[1]);

    let badge = Paragraph::new(Line::from(Span::styled(
        "OFFLINE / NO-NET",
        Style::default()
            .fg(Color::Black)
            .bg(Color::Green)
            .add_modifier(Modifier::BOLD),
    )))
    .alignment(Alignment::Center)
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(badge, cols[2]);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &App) {
    let status_style = if app.status_is_error {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Green)
    };

    let hint = if app.is_editing() {
        "EDIT MODE: Type text | Backspace delete | Enter confirm | Esc cancel"
    } else {
        match app.active_tab {
            Tab::Generate => {
                "[g/Enter] generate  [w] words  [m] entropy mode  [e] entropy  [p] passphrase  [r] reveal/hide  [Tab/1-5] tabs  [q] quit"
            }
            Tab::Recover => {
                "[e] edit mnemonic  [p] edit passphrase  [Enter] validate & load  [r] reveal/hide  [Tab/1-5] tabs  [q] quit"
            }
            Tab::Derive => {
                "[c/←→] coin  [↑↓/jk] row  [a/A] acct  [b] change  [+/-] start  [s] batch  [u] custom path  [x] preset  [r] reveal  [4/Enter] QR  [q] quit"
            }
            Tab::Qr => "[←→/t] target  [r] reveal/hide secret QR  [Tab/1-5] tabs  [q] quit",
            Tab::Settings => {
                "[m] auto-mask  [w] WIF col  [z] quiet zone  [c/Enter] zeroize session  [Tab/1-5] tabs  [q] quit"
            }
        }
    };

    let text = vec![
        Line::from(Span::styled(format!(" {}", app.status), status_style)),
        Line::from(Span::styled(
            format!(" {hint}"),
            Style::default().fg(Color::DarkGray),
        )),
    ];
    let footer = Paragraph::new(text).block(Block::default().borders(Borders::TOP));
    frame.render_widget(footer, area);
}

fn render_generate(frame: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7), // Controls
            Constraint::Min(8),    // Mnemonic grid
            Constraint::Length(5), // Mixing notes & warnings
        ])
        .split(area);

    let entropy_disp = if app.user_entropy_input.is_empty() {
        "(none)".to_owned()
    } else if app.reveal_secrets || app.edit_field == EditField::UserEntropy {
        app.user_entropy_input.to_string()
    } else {
        SecretString::masked_placeholder().to_owned()
    };

    let pass_disp = if app.passphrase_input.is_empty() {
        "(none)".to_owned()
    } else if app.reveal_secrets {
        app.passphrase_input.to_string()
    } else {
        SecretString::masked_placeholder().to_owned()
    };

    let entropy_marker = if app.edit_field == EditField::UserEntropy {
        " > "
    } else {
        "   "
    };
    let pass_marker = if app.edit_field == EditField::Passphrase {
        " > "
    } else {
        "   "
    };

    let ctrl_lines = vec![
        Line::from(vec![
            Span::raw("   Word count [w]:        "),
            Span::styled(
                format!(
                    "{} words ({} bits)",
                    app.word_count.words(),
                    app.word_count.entropy_bits()
                ),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::raw("   Entropy source [m]:    "),
            Span::styled(app.entropy_mode.label(), Style::default().fg(Color::Yellow)),
        ]),
        Line::from(vec![
            Span::styled(entropy_marker, Style::default().fg(Color::Yellow)),
            Span::raw("User entropy [e]:      "),
            Span::raw(entropy_disp),
        ]),
        Line::from(vec![
            Span::styled(pass_marker, Style::default().fg(Color::Yellow)),
            Span::raw("BIP39 Passphrase [p]:  "),
            Span::raw(pass_disp),
        ]),
        Line::from(Span::styled(
            "   Press [g] or [Enter] to generate a fresh mnemonic using OS CSPRNG.",
            Style::default().fg(Color::Gray),
        )),
    ];
    let controls = Paragraph::new(ctrl_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Entropy & Options "),
    );
    frame.render_widget(controls, rows[0]);

    // Mnemonic grid (masked by default!)
    let mnemonic_block = Block::default()
        .borders(Borders::ALL)
        .title(if app.reveal_secrets {
            " Mnemonic Phrase (REVEALED — KEEP PRIVATE!) "
        } else {
            " Mnemonic Phrase (MASKED — press 'r' to reveal) "
        });

    if let Some(ref mnemonic) = app.active_mnemonic {
        let phrase = mnemonic.phrase();
        let words: Vec<&str> = phrase.expose().split_whitespace().collect();
        let mut lines = Vec::new();
        for chunk in words.chunks(4) {
            let start_idx = lines.len() * 4;
            let mut spans = Vec::new();
            for (offset, word) in chunk.iter().enumerate() {
                let shown = if app.reveal_secrets {
                    *word
                } else {
                    "••••••"
                };
                let color = if app.reveal_secrets {
                    Color::White
                } else {
                    Color::DarkGray
                };
                spans.push(Span::styled(
                    format!("{:>2}. {:<14} ", start_idx + offset + 1, shown),
                    Style::default().fg(color),
                ));
            }
            lines.push(Line::from(spans));
        }
        let grid = Paragraph::new(lines).block(mnemonic_block);
        frame.render_widget(grid, rows[1]);
    } else {
        let empty = Paragraph::new(
            "\nNo mnemonic generated yet. Press [g] to generate or switch to tab [2] to recover.",
        )
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::DarkGray))
        .block(mnemonic_block);
        frame.render_widget(empty, rows[1]);
    }

    let mut note_lines = vec![Line::from(
        " Mixing: SHA-256(\"coldkey-entropy-v1\" || len(os) || os || len(user) || user) — OS CSPRNG always included.",
    )];
    if app.last_warnings.is_empty() {
        note_lines.push(Line::from(Span::styled(
            " No warnings.",
            Style::default().fg(Color::Green),
        )));
    } else {
        for w in &app.last_warnings {
            note_lines.push(Line::from(Span::styled(
                format!(" Warning: {w}"),
                Style::default().fg(Color::Yellow),
            )));
        }
    }
    let notes = Paragraph::new(note_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Security & Entropy Notes "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(notes, rows[2]);
}

fn render_recover(frame: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(6), // Mnemonic input
            Constraint::Length(4), // Passphrase input
            Constraint::Length(4), // Validation result
            Constraint::Min(4),    // Info
        ])
        .split(area);

    let shown_mnemonic = if app.recover_input.is_empty() {
        "(press 'e' to type or paste 12/15/18/21/24-word BIP39 mnemonic)".to_owned()
    } else if app.reveal_secrets {
        app.recover_input.to_string()
    } else {
        let count = app.recover_input.split_whitespace().count().max(1);
        format!(
            "{}  ({count} words entered — press 'r' to reveal)",
            std::iter::repeat_n("••••", count)
                .collect::<Vec<_>>()
                .join(" ")
        )
    };
    let m_border = if app.edit_field == EditField::RecoverMnemonic {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };
    let m_box = Paragraph::new(shown_mnemonic)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(m_border)
                .title(" Mnemonic Input [e] "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(m_box, rows[0]);

    let pass_shown = if app.passphrase_input.is_empty() {
        "(optional — press 'p' to edit)".to_owned()
    } else if app.reveal_secrets {
        app.passphrase_input.to_string()
    } else {
        SecretString::masked_placeholder().to_owned()
    };
    let p_border = if app.edit_field == EditField::Passphrase {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };
    let p_box = Paragraph::new(pass_shown).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(p_border)
            .title(" Optional BIP39 Passphrase [p] "),
    );
    frame.render_widget(p_box, rows[1]);

    let status_line = match &app.recover_status {
        Some(Ok(msg)) => Line::from(Span::styled(
            format!(" {msg}"),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )),
        Some(Err(err)) => Line::from(Span::styled(
            format!(" INVALID: {err}"),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )),
        None => Line::from(Span::styled(
            " Not yet validated. Press [Enter] to validate and load.",
            Style::default().fg(Color::DarkGray),
        )),
    };
    let v_box = Paragraph::new(status_line).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Checksum Verification "),
    );
    frame.render_widget(v_box, rows[2]);

    let info = Paragraph::new(
        "Tip: Any mistyped word, invalid word count, or wrong checksum is rejected with exact word index (1-based). Passphrases are NFKD-normalized per BIP39; a wrong passphrase silently produces a different wallet.",
    )
    .block(Block::default().borders(Borders::ALL).title(" Notes "))
    .wrap(Wrap { trim: true });
    frame.render_widget(info, rows[3]);
}

fn render_derive(frame: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(9), // Coin, path, fingerprint, xpub/zpub/descriptor
            Constraint::Min(8),    // Derived table
        ])
        .split(area);

    let mode_line = if app.use_custom_path {
        format!("Custom path: {}", app.custom_path_input)
    } else {
        format!(
            "Preset: {}  |  Account: {}'  |  Change: {}  |  Range: {}..={}  |  Batch [s]: {}",
            app.coin_profile.path_template(),
            app.account,
            app.change,
            app.start_index,
            app.start_index
                .saturating_add(app.batch_size.saturating_sub(1)),
            app.batch_size
        )
    };

    let mut header_lines = vec![
        Line::from(vec![
            Span::raw(" Coin [c/←→]: "),
            Span::styled(
                format!("< {} >", app.coin_profile.label()),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("   [{}]", app.coin_profile.curve()),
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(format!(" {mode_line}")),
    ];

    if let Some(ref batch) = app.derived {
        if let Some(ref fp) = batch.master_fingerprint {
            header_lines.push(Line::from(format!(" fp:   {fp}")));
        }
        if let Some(ref spub) = batch.slip132_xpub
            && let Some((prefix, _)) = crate::crypto::coins::slip132_prefixes(batch.profile)
        {
            header_lines.push(Line::from(format!(" {prefix}: {spub}")));
        } else if let Some(ref xpub) = batch.account_xpub {
            header_lines.push(Line::from(format!(" xpub: {xpub}")));
        }
        if let Some(ref desc) = batch.output_descriptor {
            header_lines.push(Line::from(format!(" desc: {desc}")));
        }
        if let Some(ref xprv) = batch.account_xprv {
            let shown = if app.reveal_secrets {
                xprv.expose()
            } else {
                SecretString::masked_placeholder()
            };
            header_lines.push(Line::from(format!(" xprv: {shown}")));
        }
    }

    let ctrl = Paragraph::new(header_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Derivation Profile "),
    );
    frame.render_widget(ctrl, rows[0]);

    let Some(ref batch) = app.derived else {
        let empty = Paragraph::new(
            "\nNo active wallet loaded. Generate one in tab [1] or recover one in tab [2].",
        )
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Derived Addresses "),
        );
        frame.render_widget(empty, rows[1]);
        return;
    };

    let mut header_cells = vec!["IDX", "PATH", "ADDRESS", "PRIVATE KEY"];
    if app.show_wif_column {
        header_cells.push("WIF / KEYPAIR");
    }
    let header = Row::new(header_cells.into_iter().map(Cell::from)).style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let table_rows: Vec<Row> = batch
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let pk = if app.reveal_secrets {
                e.private_key.expose().to_owned()
            } else {
                SecretString::masked_placeholder().to_owned()
            };
            let mut cells = vec![
                Cell::from(e.index.to_string()),
                Cell::from(e.path.clone()),
                Cell::from(e.address.clone()),
                Cell::from(pk),
            ];
            if app.show_wif_column {
                let wif = match &e.wif_or_keypair {
                    Some(w) if app.reveal_secrets => w.expose().to_owned(),
                    Some(_) => SecretString::masked_placeholder().to_owned(),
                    None => "-".to_owned(),
                };
                cells.push(Cell::from(wif));
            }
            let style = if i == app.selected_row {
                Style::default()
                    .bg(Color::DarkGray)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Row::new(cells).style(style)
        })
        .collect();

    let widths: Vec<Constraint> = if app.show_wif_column {
        vec![
            Constraint::Length(6),
            Constraint::Length(20),
            Constraint::Min(38),
            Constraint::Length(22),
            Constraint::Length(22),
        ]
    } else {
        vec![
            Constraint::Length(6),
            Constraint::Length(20),
            Constraint::Min(44),
            Constraint::Length(24),
        ]
    };

    let title = if app.reveal_secrets {
        " Derived Addresses (PRIVATE KEYS REVEALED!) "
    } else {
        " Derived Addresses (Private keys masked — press 'r' to reveal) "
    };
    let table = Table::new(table_rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(table, rows[1]);
}

fn render_settings(frame: &mut Frame, area: Rect, app: &App) {
    let lines = vec![
        Line::from(Span::styled(
            " Security & Hygiene Settings",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "  [m] Auto-mask secrets on tab switch:   {}",
            if app.auto_mask_on_tab_switch {
                "ON"
            } else {
                "OFF"
            }
        )),
        Line::from(format!(
            "  [w] Show WIF / Keypair column:         {}",
            if app.show_wif_column { "ON" } else { "OFF" }
        )),
        Line::from(format!(
            "  [z] QR quiet-zone padding:             {}",
            if app.qr_quiet_zone_enabled {
                "ON (4 modules/side)"
            } else {
                "OFF (0 modules — harder to scan)"
            }
        )),
        Line::from(""),
        Line::from(Span::styled(
            "  [c / Enter] Clear & Zeroize Session (wipes mnemonic, passphrase, entropy, derived keys)",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(""),
        Line::from(Span::styled(
            " Offline Guarantee & Build Info",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  • Zero networking crates compiled in (no HTTP/RPC/TLS/DNS/socket clients)."),
        Line::from(
            "  • Secrets wrapped in zeroize-on-drop types; never logged or written to disk.",
        ),
        Line::from(
            "  • Secrets start masked on launch; QR codes warn before rendering secret keys.",
        ),
        Line::from(format!(
            "  • Version: {}  |  License: MIT OR Apache-2.0",
            env!("CARGO_PKG_VERSION")
        )),
    ];

    let panel = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Settings "))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}
