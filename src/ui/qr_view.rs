use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use tui_qrcode::{Colors, QrCodeWidget, QuietZone, Scaling};

use crate::qr::{build_qr_code, fits_in_pane, min_terminal_size};
use crate::ui::app::App;

pub fn render_qr_tab(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Target selector
            Constraint::Length(3), // Security warning banner
            Constraint::Min(6),    // QR canvas or fallback
        ])
        .split(area);

    let selector_line = Line::from(vec![
        Span::styled(" Target: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("< {} >", app.qr_target.label()),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        Span::styled(
            "[Left/Right or t] switch target  [r] reveal/hide secret QR",
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    let selector = Paragraph::new(selector_line)
        .block(Block::default().borders(Borders::ALL).title(" QR Target "));
    frame.render_widget(selector, chunks[0]);

    let Some(payload) = app.current_qr_payload() else {
        let empty = Paragraph::new(
            "No data available for this QR target yet.\nGenerate or recover a mnemonic first (tabs 1 or 2), or switch target (e.g. Solana has no xpub).",
        )
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title(" QR Code "))
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, chunks[2]);
        return;
    };

    // Prominent security banner distinguishing SECRET vs PUBLIC QR payloads.
    let banner_style = if payload.is_secret() {
        Style::default()
            .fg(Color::Black)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD)
    };
    let banner = Paragraph::new(Line::from(Span::styled(
        format!(" {} ", payload.security_banner()),
        banner_style,
    )))
    .alignment(Alignment::Center)
    .block(Block::default().borders(Borders::ALL).title(" Security "));
    frame.render_widget(banner, chunks[1]);

    let qr_block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {} ", payload.label));
    let inner = qr_block.inner(chunks[2]);
    frame.render_widget(qr_block, chunks[2]);

    // Refuse to render sensitive QR codes until explicitly revealed.
    if payload.is_secret() && !app.reveal_secrets {
        let masked = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "SECRET QR CODE HIDDEN",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from("This QR encodes sensitive key material (spending access)."),
            Line::from("Verify your screen is private, then press [r] to reveal."),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
        frame.render_widget(masked, inner);
        return;
    }

    let qr = match build_qr_code(payload.data.expose()) {
        Ok(q) => q,
        Err(e) => {
            let err = Paragraph::new(format!("Failed to build QR code: {e}"))
                .style(Style::default().fg(Color::Red))
                .alignment(Alignment::Center);
            frame.render_widget(err, inner);
            return;
        }
    };

    let qz = if app.qr_quiet_zone_enabled {
        crate::qr::DEFAULT_QUIET_ZONE
    } else {
        0
    };
    let (min_w, min_h) = min_terminal_size(&qr, qz);

    if !fits_in_pane(&qr, qz, inner.width, inner.height) {
        let fallback = Paragraph::new(vec![
            Line::from(Span::styled(
                "TERMINAL PANE TOO SMALL TO RENDER SCANNABLE QR",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(format!(
                "Required inner pane: at least {min_w} cols x {min_h} rows (including {qz}-module quiet zone)"
            )),
            Line::from(format!(
                "Current inner pane:  {} cols x {} rows",
                inner.width, inner.height
            )),
            Line::from(""),
            Line::from("Resize your terminal window or decrease font size."),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
        frame.render_widget(fallback, inner);
        return;
    }

    // Center the QR code with explicit quiet-zone padding and Colors::Inverted for dark terminals.
    let quiet_zone = if app.qr_quiet_zone_enabled {
        QuietZone::Enabled
    } else {
        QuietZone::Disabled
    };
    let widget = QrCodeWidget::new(qr)
        .colors(Colors::Inverted)
        .quiet_zone(quiet_zone)
        .scaling(Scaling::Exact(1, 1));

    let qr_size = widget.size(inner);
    let offset_x = inner.width.saturating_sub(qr_size.width) / 2;
    let offset_y = inner.height.saturating_sub(qr_size.height) / 2;
    let centered = Rect {
        x: inner.x + offset_x,
        y: inner.y + offset_y,
        width: qr_size.width.min(inner.width),
        height: qr_size.height.min(inner.height),
    };

    frame.render_widget(widget, centered);
}
