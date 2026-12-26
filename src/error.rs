use thiserror::Error;

/// Unified error type for coldkey.
///
/// Variants intentionally never carry secret material (mnemonics, seeds,
/// passphrases, or private keys) so errors are safe to display or return.
#[derive(Debug, Error)]
pub enum WalletError {
    #[error("OS CSPRNG failed: {0}")]
    Rng(String),

    #[error("invalid word count {0}; expected one of 12, 15, 18, 21, or 24")]
    InvalidWordCount(usize),

    #[error("invalid entropy input: {0}")]
    InvalidEntropy(String),

    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    #[error("invalid derivation path: {0}")]
    InvalidPath(String),

    #[error("Ed25519 (SLIP-0010) derivation requires all path segments to be hardened: {0}")]
    UnhardenedEd25519Path(String),

    #[error("invalid batch range {start}..={end}: {reason}")]
    InvalidBatchRange {
        start: u32,
        end: u32,
        reason: String,
    },

    #[error("key derivation failed: {0}")]
    Derivation(String),

    #[error("address encoding failed: {0}")]
    Encoding(String),

    #[error("QR generation failed: {0}")]
    Qr(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, WalletError>;
