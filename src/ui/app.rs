use std::str::FromStr;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::coins::{
    CoinProfile, DerivationBatch, derive_custom_path, derive_profile_batch, slip132_prefixes,
};
use crate::crypto::entropy::{UserEntropy, WordCount};
use crate::crypto::mnemonic::ParsedMnemonic;
use crate::crypto::path::{DerivationPath, MAX_BATCH_SIZE};
use crate::crypto::secret::SecretString;
use crate::qr::QrPayload;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Generate,
    Recover,
    Derive,
    Qr,
    Settings,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Self::Generate,
        Self::Recover,
        Self::Derive,
        Self::Qr,
        Self::Settings,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Generate => "1 Generate",
            Self::Recover => "2 Recover",
            Self::Derive => "3 Derive",
            Self::Qr => "4 QR",
            Self::Settings => "5 Settings",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyMode {
    OsOnly,
    Hex,
    Dice,
    Custom,
}

impl EntropyMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::OsOnly => "OS CSPRNG only",
            Self::Hex => "OS + Hex entropy",
            Self::Dice => "OS + Dice rolls (1-6)",
            Self::Custom => "OS + Custom seed material",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::OsOnly => Self::Hex,
            Self::Hex => Self::Dice,
            Self::Dice => Self::Custom,
            Self::Custom => Self::OsOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrTarget {
    Address,
    AccountXpub,
    Slip132Xpub,
    OutputDescriptor,
    PrivateKey,
    WifOrKeypair,
    Mnemonic,
}

impl QrTarget {
    pub const ALL: [QrTarget; 7] = [
        Self::Address,
        Self::AccountXpub,
        Self::Slip132Xpub,
        Self::OutputDescriptor,
        Self::PrivateKey,
        Self::WifOrKeypair,
        Self::Mnemonic,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Address => "Selected Address (PUBLIC)",
            Self::AccountXpub => "Account xpub (PUBLIC)",
            Self::Slip132Xpub => "Account zpub / ypub (PUBLIC)",
            Self::OutputDescriptor => "Output Descriptor (PUBLIC)",
            Self::PrivateKey => "Selected Private Key (SECRET)",
            Self::WifOrKeypair => "WIF / Keypair (SECRET)",
            Self::Mnemonic => "Mnemonic Phrase (SECRET)",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditField {
    None,
    UserEntropy,
    Passphrase,
    RecoverMnemonic,
    CustomPath,
}

/// Interactive TUI state. All secret buffers are zeroized on drop or session clear.
pub struct App {
    pub active_tab: Tab,
    pub should_quit: bool,
    pub edit_field: EditField,
    pub status: String,
    pub status_is_error: bool,

    // Secret visibility (always starts masked!)
    pub reveal_secrets: bool,

    // Settings
    pub auto_mask_on_tab_switch: bool,
    pub show_wif_column: bool,
    pub qr_quiet_zone_enabled: bool,

    // Generate / wallet state
    pub word_count: WordCount,
    pub entropy_mode: EntropyMode,
    pub user_entropy_input: Zeroizing<String>,
    pub passphrase_input: Zeroizing<String>,
    pub recover_input: Zeroizing<String>,
    pub active_mnemonic: Option<ParsedMnemonic>,
    pub last_warnings: Vec<String>,
    pub recover_status: Option<Result<String, String>>,

    // Derivation state
    pub coin_profile: CoinProfile,
    pub custom_path_input: String,
    pub use_custom_path: bool,
    pub account: u32,
    pub change: u32,
    pub start_index: u32,
    pub batch_size: u32,
    pub selected_row: usize,
    pub derived: Option<DerivationBatch>,

    // QR tab state
    pub qr_target: QrTarget,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self {
            active_tab: Tab::Generate,
            should_quit: false,
            edit_field: EditField::None,
            status: "Ready — all operations run strictly offline (zero networking).".to_owned(),
            status_is_error: false,
            reveal_secrets: false,
            auto_mask_on_tab_switch: true,
            show_wif_column: false,
            qr_quiet_zone_enabled: true,
            word_count: WordCount::W24,
            entropy_mode: EntropyMode::OsOnly,
            user_entropy_input: Zeroizing::new(String::new()),
            passphrase_input: Zeroizing::new(String::new()),
            recover_input: Zeroizing::new(String::new()),
            active_mnemonic: None,
            last_warnings: Vec::new(),
            recover_status: None,
            coin_profile: CoinProfile::BitcoinSegwit,
            custom_path_input: "m/84'/0'/0'/0/0".to_owned(),
            use_custom_path: false,
            account: 0,
            change: 0,
            start_index: 0,
            batch_size: 5,
            selected_row: 0,
            derived: None,
            qr_target: QrTarget::Address,
        }
    }

    pub fn is_editing(&self) -> bool {
        self.edit_field != EditField::None
    }

    pub fn set_status(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status = msg.into();
        self.status_is_error = is_error;
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        if self.active_tab != tab {
            self.active_tab = tab;
            self.edit_field = EditField::None;
            if self.auto_mask_on_tab_switch && self.reveal_secrets {
                self.reveal_secrets = false;
                self.set_status(
                    "Secrets auto-masked on tab switch. Press 'r' to reveal.",
                    false,
                );
            }
        }
    }

    pub fn toggle_reveal(&mut self) {
        self.reveal_secrets = !self.reveal_secrets;
        if self.reveal_secrets {
            self.set_status(
                "WARNING: Secrets revealed on screen. Press 'r' to hide again.",
                false,
            );
        } else {
            self.set_status("Secrets masked.", false);
        }
    }

    pub fn active_edit_buffer_mut(&mut self) -> Option<&mut String> {
        match self.edit_field {
            EditField::None => None,
            EditField::UserEntropy => Some(&mut self.user_entropy_input),
            EditField::Passphrase => Some(&mut self.passphrase_input),
            EditField::RecoverMnemonic => Some(&mut self.recover_input),
            EditField::CustomPath => Some(&mut self.custom_path_input),
        }
    }

    pub fn commit_edit(&mut self) {
        let field = self.edit_field;
        self.edit_field = EditField::None;
        match field {
            EditField::RecoverMnemonic => self.recover_from_input(),
            EditField::CustomPath => {
                self.use_custom_path = !self.custom_path_input.trim().is_empty();
                self.rederive();
            }
            EditField::Passphrase => {
                if self.active_mnemonic.is_some() {
                    self.rederive();
                    self.set_status("Passphrase updated and keys re-derived.", false);
                } else {
                    self.set_status("Passphrase updated (masked).", false);
                }
            }
            EditField::UserEntropy => {
                self.set_status("User entropy updated. Press 'g' to generate.", false);
            }
            EditField::None => {}
        }
    }

    pub fn generate_new(&mut self) {
        let user_entropy = match self.entropy_mode {
            EntropyMode::OsOnly => None,
            EntropyMode::Hex => Some(UserEntropy::Hex(self.user_entropy_input.to_string())),
            EntropyMode::Dice => Some(UserEntropy::Dice(self.user_entropy_input.to_string())),
            EntropyMode::Custom => Some(UserEntropy::Custom(self.user_entropy_input.to_string())),
        };

        match ParsedMnemonic::generate(self.word_count, user_entropy.as_ref()) {
            Ok((mnemonic, warnings)) => {
                self.last_warnings = warnings;
                self.active_mnemonic = Some(mnemonic);
                self.reveal_secrets = false;
                self.selected_row = 0;
                self.rederive();
                self.set_status(
                    format!(
                        "Generated {}-word BIP39 mnemonic (masked). Press 'r' to reveal.",
                        self.word_count.words()
                    ),
                    false,
                );
            }
            Err(e) => {
                self.set_status(format!("Generate failed: {e}"), true);
            }
        }
    }

    pub fn recover_from_input(&mut self) {
        match ParsedMnemonic::parse(self.recover_input.as_str()) {
            Ok(mnemonic) => {
                let words = mnemonic.word_count();
                self.recover_status = Some(Ok(format!(
                    "VALID BIP39 mnemonic ({words} words, checksum OK)"
                )));
                self.active_mnemonic = Some(mnemonic);
                self.last_warnings.clear();
                self.reveal_secrets = false;
                self.selected_row = 0;
                self.rederive();
                self.set_status(
                    format!("Recovered valid {words}-word mnemonic. Derived keys ready."),
                    false,
                );
            }
            Err(e) => {
                self.recover_status = Some(Err(e.to_string()));
                self.set_status(format!("Invalid mnemonic: {e}"), true);
            }
        }
    }

    pub fn rederive(&mut self) {
        let Some(ref mnemonic) = self.active_mnemonic else {
            self.derived = None;
            return;
        };
        let seed = mnemonic.to_seed(self.passphrase_input.as_str());
        let result = if self.use_custom_path {
            match DerivationPath::from_str(self.custom_path_input.trim()) {
                Ok(path) => derive_custom_path(seed.expose(), self.coin_profile, &path),
                Err(e) => Err(e),
            }
        } else {
            let end = self
                .start_index
                .saturating_add(self.batch_size.saturating_sub(1));
            derive_profile_batch(
                seed.expose(),
                self.coin_profile,
                self.account,
                self.change,
                self.start_index,
                end,
            )
        };

        match result {
            Ok(batch) => {
                if self.selected_row >= batch.entries.len() {
                    self.selected_row = 0;
                }
                self.derived = Some(batch);
                self.status_is_error = false;
            }
            Err(e) => {
                self.derived = None;
                self.set_status(format!("Derivation error: {e}"), true);
            }
        }
    }

    pub fn step_batch_size(&mut self) {
        self.batch_size = match self.batch_size {
            1 => 5,
            5 => 10,
            10 => 20,
            _ => 1,
        };
        if self.batch_size > MAX_BATCH_SIZE {
            self.batch_size = 5;
        }
        self.rederive();
    }

    pub fn clear_session(&mut self) {
        self.user_entropy_input.zeroize();
        self.passphrase_input.zeroize();
        self.recover_input.zeroize();
        self.active_mnemonic = None;
        self.derived = None;
        self.last_warnings.clear();
        self.recover_status = None;
        self.reveal_secrets = false;
        self.selected_row = 0;
        self.set_status("Session cleared and sensitive buffers zeroized.", false);
    }

    /// Builds the currently selected QR payload (if available).
    pub fn current_qr_payload(&self) -> Option<QrPayload> {
        match self.qr_target {
            QrTarget::Address => {
                let entry = self.derived.as_ref()?.entries.get(self.selected_row)?;
                Some(QrPayload::public(
                    format!("{} Address ({})", self.coin_profile.ticker(), entry.path),
                    entry.address.clone(),
                ))
            }
            QrTarget::AccountXpub => {
                let xpub = self.derived.as_ref()?.account_xpub.as_ref()?;
                Some(QrPayload::public(
                    format!("{} Account xpub", self.coin_profile.ticker()),
                    xpub.clone(),
                ))
            }
            QrTarget::Slip132Xpub => {
                let spub = self.derived.as_ref()?.slip132_xpub.as_ref()?;
                let prefix = slip132_prefixes(self.coin_profile)
                    .map(|(p, _)| p)
                    .unwrap_or("xpub");
                Some(QrPayload::public(
                    format!("{} Account {prefix}", self.coin_profile.ticker()),
                    spub.clone(),
                ))
            }
            QrTarget::OutputDescriptor => {
                let desc = self.derived.as_ref()?.output_descriptor.as_ref()?;
                Some(QrPayload::public(
                    format!("{} Output Descriptor", self.coin_profile.ticker()),
                    desc.clone(),
                ))
            }
            QrTarget::PrivateKey => {
                let entry = self.derived.as_ref()?.entries.get(self.selected_row)?;
                Some(QrPayload::secret(
                    format!(
                        "{} Private Key ({})",
                        self.coin_profile.ticker(),
                        entry.path
                    ),
                    entry.private_key.clone(),
                ))
            }
            QrTarget::WifOrKeypair => {
                let entry = self.derived.as_ref()?.entries.get(self.selected_row)?;
                let wif = entry.wif_or_keypair.as_ref()?;
                let label = if self.coin_profile == CoinProfile::Solana {
                    "Solana Keypair (Base58)"
                } else {
                    "WIF Private Key"
                };
                Some(QrPayload::secret(
                    format!("{label} ({})", entry.path),
                    wif.clone(),
                ))
            }
            QrTarget::Mnemonic => {
                let m = self.active_mnemonic.as_ref()?;
                Some(QrPayload::secret(
                    format!("BIP39 Mnemonic ({} words)", m.word_count()),
                    SecretString::new(m.phrase().expose().to_owned()),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_starts_masked_and_auto_masks_on_tab_switch() {
        let mut app = App::new();
        assert!(!app.reveal_secrets);
        app.generate_new();
        assert!(app.active_mnemonic.is_some());
        assert!(app.derived.is_some());

        app.toggle_reveal();
        assert!(app.reveal_secrets);
        app.switch_tab(Tab::Derive);
        assert!(!app.reveal_secrets);
    }

    #[test]
    fn app_recover_and_clear_zeroizes() {
        let mut app = App::new();
        app.recover_input.push_str(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        );
        app.recover_from_input();
        assert!(matches!(app.recover_status, Some(Ok(_))));
        assert!(app.current_qr_payload().is_some());

        app.clear_session();
        assert!(app.active_mnemonic.is_none());
        assert!(app.derived.is_none());
        assert!(app.recover_input.is_empty());
        assert!(app.passphrase_input.is_empty());
    }
}
