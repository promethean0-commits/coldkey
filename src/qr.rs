use qrcode::{EcLevel, QrCode};

use crate::crypto::secret::SecretString;
use crate::error::{Result, WalletError};

/// Default quiet-zone margin (in QR modules) rendered around every QR code.
pub const DEFAULT_QUIET_ZONE: u16 = 2;

/// Security classification of a QR payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sensitivity {
    /// Safe to share publicly (receiving addresses, account xpub).
    Public,
    /// Sensitive secret material (mnemonic, private key, WIF, xprv, Solana keypair).
    Secret,
}

/// Typed QR payload carrying its sensitivity tag and zeroizing content wrapper.
#[derive(Debug, Clone)]
pub struct QrPayload {
    pub label: String,
    pub data: SecretString,
    pub sensitivity: Sensitivity,
}

impl QrPayload {
    pub fn public(label: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            data: SecretString::new(data.into()),
            sensitivity: Sensitivity::Public,
        }
    }

    pub fn secret(label: impl Into<String>, data: SecretString) -> Self {
        Self {
            label: label.into(),
            data,
            sensitivity: Sensitivity::Secret,
        }
    }

    pub fn is_secret(&self) -> bool {
        self.sensitivity == Sensitivity::Secret
    }

    /// Returns a prominent security warning when displaying sensitive QR data.
    pub fn security_banner(&self) -> &'static str {
        match self.sensitivity {
            Sensitivity::Public => "PUBLIC DATA — safe to scan with watch-only or sending wallets.",
            Sensitivity::Secret => {
                "SECURITY WARNING: SECRET KEY MATERIAL — ensure no cameras, screen recorders, or observers are present before revealing or scanning!"
            }
        }
    }
}

/// Encodes payload bytes into a QR matrix with medium error correction (`EcLevel::M`).
pub fn build_qr_code(data: &str) -> Result<QrCode> {
    if data.is_empty() {
        return Err(WalletError::Qr("cannot encode empty QR payload".to_owned()));
    }
    QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .map_err(|e| WalletError::Qr(format!("failed to encode QR code: {e}")))
}

/// Computes minimum `(columns, rows)` needed to render a QR code in half-block terminal cells
/// including quiet-zone padding on all four sides.
///
/// Each horizontal module takes 1 terminal column; two vertical modules pack into 1 terminal row.
pub fn min_terminal_size(qr: &QrCode, quiet_zone: u16) -> (u16, u16) {
    let modules = qr.width() as u16;
    let total_modules = modules.saturating_add(quiet_zone.saturating_mul(2));
    let min_cols = total_modules;
    let min_rows = total_modules.div_ceil(2);
    (min_cols, min_rows)
}

/// Returns true if the pane area can display the entire QR matrix + quiet zone without clipping.
pub fn fits_in_pane(qr: &QrCode, quiet_zone: u16, area_width: u16, area_height: u16) -> bool {
    let (min_cols, min_rows) = min_terminal_size(qr, quiet_zone);
    area_width >= min_cols && area_height >= min_rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_payload_classification_and_size_guard() {
        let pub_p = QrPayload::public("BTC Address", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        assert!(!pub_p.is_secret());
        assert!(pub_p.security_banner().contains("PUBLIC"));

        let sec_p = QrPayload::secret("Private Key", SecretString::from("deadbeef"));
        assert!(sec_p.is_secret());
        assert!(sec_p.security_banner().contains("WARNING"));
        assert!(!format!("{sec_p:?}").contains("deadbeef"));

        let qr = build_qr_code(pub_p.data.expose()).unwrap();
        let (min_w, min_h) = min_terminal_size(&qr, DEFAULT_QUIET_ZONE);
        assert!(min_w >= qr.width() as u16 + 4);
        assert!(fits_in_pane(&qr, DEFAULT_QUIET_ZONE, min_w, min_h));
        assert!(!fits_in_pane(&qr, DEFAULT_QUIET_ZONE, min_w - 1, min_h));
        assert!(!fits_in_pane(&qr, DEFAULT_QUIET_ZONE, min_w, min_h - 1));
    }

    #[test]
    fn empty_qr_rejected() {
        assert!(build_qr_code("").is_err());
    }
}
