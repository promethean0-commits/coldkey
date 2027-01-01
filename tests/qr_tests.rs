use ratatui::Terminal;
use ratatui::backend::TestBackend;

use coldkey::crypto::coins::CoinProfile;
use coldkey::ui::app::{App, QrTarget, Tab};
use coldkey::ui::render::render_app;

const ABANDON_12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn tui_renders_all_tabs_with_offline_badge_and_masking() {
    let backend = TestBackend::new(110, 42);
    let mut terminal = Terminal::new(backend).unwrap();
    let mut app = App::new();
    app.recover_input.push_str(ABANDON_12);
    app.recover_from_input();

    for tab in Tab::ALL {
        app.switch_tab(tab);
        terminal.draw(|f| render_app(f, &app)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            screen.contains("OFFLINE / NO-NET"),
            "missing OFFLINE / NO-NET badge on tab {tab:?}"
        );
    }

    // Generate tab masks mnemonic by default.
    app.switch_tab(Tab::Generate);
    terminal.draw(|f| render_app(f, &app)).unwrap();
    let gen_masked = buffer_text(&terminal);
    assert!(!gen_masked.contains("abandon"));
    assert!(gen_masked.contains("••••••"));

    // Derive tab displays public BTC address, master fingerprint, zpub, and descriptor while hiding private key.
    app.coin_profile = CoinProfile::BitcoinSegwit;
    app.rederive();
    app.switch_tab(Tab::Derive);
    terminal.draw(|f| render_app(f, &app)).unwrap();
    let derive_screen = buffer_text(&terminal);
    assert!(derive_screen.contains("73c5da0a"));
    assert!(derive_screen.contains("zpub6rFR7y4Q2Aij"));
    assert!(derive_screen.contains("wpkh([73c5da0a/84h/0h/0h]"));
    assert!(derive_screen.contains("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"));
    assert!(derive_screen.contains("••••••••••••••••"));
}

#[test]
fn qr_tab_blocks_secret_until_revealed_and_guards_small_terminal() {
    let mut app = App::new();
    app.recover_input.push_str(ABANDON_12);
    app.recover_from_input();
    app.switch_tab(Tab::Qr);

    // Public address QR renders cleanly on a large pane.
    let mut large = Terminal::new(TestBackend::new(100, 42)).unwrap();
    app.qr_target = QrTarget::Address;
    large.draw(|f| render_app(f, &app)).unwrap();
    let pub_screen = buffer_text(&large);
    assert!(pub_screen.contains("PUBLIC DATA"));
    assert!(pub_screen.contains('▀') || pub_screen.contains('▄') || pub_screen.contains('█'));

    // New watch-only public QR targets (zpub and descriptor) render cleanly.
    for target in [QrTarget::Slip132Xpub, QrTarget::OutputDescriptor] {
        app.qr_target = target;
        assert!(!app.current_qr_payload().unwrap().is_secret());
    }

    // Secret QR is hidden with warning until revealed.
    app.qr_target = QrTarget::Mnemonic;
    app.reveal_secrets = false;
    large.draw(|f| render_app(f, &app)).unwrap();
    let hidden_screen = buffer_text(&large);
    assert!(hidden_screen.contains("SECURITY WARNING"));
    assert!(hidden_screen.contains("SECRET QR CODE HIDDEN"));

    // Tiny pane triggers size guard fallback instead of clipped QR.
    let mut tiny = Terminal::new(TestBackend::new(50, 18)).unwrap();
    app.qr_target = QrTarget::Address;
    tiny.draw(|f| render_app(f, &app)).unwrap();
    let tiny_screen = buffer_text(&tiny);
    assert!(tiny_screen.contains("TOO SMALL"));
    assert!(tiny_screen.contains("4-module quiet zone"));
}
