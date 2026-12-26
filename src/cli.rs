use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::str::FromStr;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::crypto::coins::{
    CoinProfile, DerivationBatch, derive_custom_path, derive_profile_batch,
};
use crate::crypto::entropy::{UserEntropy, WordCount};
use crate::crypto::mnemonic::ParsedMnemonic;
use crate::crypto::path::DerivationPath;
use crate::crypto::secret::SecretString;
use crate::error::{Result, WalletError};

const REDACTED: &str = "[REDACTED]";

#[derive(Debug, Parser)]
#[command(
    name = "coldkey",
    version,
    about = "OFFLINE / NO-NET multi-coin cryptographic wallet and key generator CLI/TUI",
    long_about = "OFFLINE / NO-NET multi-coin cryptographic wallet and key generator.\n\n\
        Entropy mixing formula (when user entropy is supplied):\n  \
        SHA-256(\"coldkey-entropy-v1\" || len_be64(os) || os || len_be64(user) || user)\n\
        truncated to the required byte count. OS CSPRNG bytes are always included so\n\
        weak user input can never reduce entropy below OS CSPRNG strength.\n\n\
        Secrets are masked by default in both CLI and TUI modes."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch the interactive terminal UI (default when no subcommand is given)
    Tui,

    /// Generate a new BIP39 mnemonic using OS CSPRNG (optionally mixed with user entropy)
    Generate(GenerateArgs),

    /// Validate an existing BIP39 mnemonic phrase and checksum
    Validate(ValidateArgs),

    /// Derive multi-coin addresses and keys from a mnemonic
    Derive(DeriveArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum OutputFormat {
    Table,
    Json,
}

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// Mnemonic length in words (12, 15, 18, 21, or 24)
    #[arg(long, default_value_t = 24)]
    pub words: usize,

    /// Optional hex-encoded user entropy mixed with OS CSPRNG (argv warning applies)
    #[arg(long, group = "user_entropy")]
    pub entropy_hex: Option<String>,

    /// Optional dice rolls (1-6) mixed with OS CSPRNG (argv warning applies)
    #[arg(long, group = "user_entropy")]
    pub dice: Option<String>,

    /// Optional freeform custom seed material mixed with OS CSPRNG (argv warning applies)
    #[arg(long, group = "user_entropy")]
    pub custom_entropy: Option<String>,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Explicitly reveal the generated mnemonic (hidden by default)
    #[arg(long, conflicts_with = "no_secrets")]
    pub reveal_secrets: bool,

    /// Explicitly mask secrets (default behavior)
    #[arg(long)]
    pub no_secrets: bool,
}

#[derive(Debug, Args)]
pub struct MnemonicSourceArgs {
    /// Read mnemonic from stdin
    #[arg(long, group = "mnemonic_source")]
    pub mnemonic_stdin: bool,

    /// Read mnemonic from a local file
    #[arg(long, group = "mnemonic_source")]
    pub mnemonic_file: Option<PathBuf>,

    /// Pass mnemonic directly on command line (NOT recommended: shell history / procfs exposure)
    #[arg(long, group = "mnemonic_source")]
    pub mnemonic: Option<String>,
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    #[command(flatten)]
    pub source: MnemonicSourceArgs,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
}

#[derive(Debug, Args)]
pub struct DeriveArgs {
    #[command(flatten)]
    pub source: MnemonicSourceArgs,

    /// Coin profile preset (btc-segwit, btc-taproot, btc-nested, btc-legacy, eth, ltc-segwit, ltc-legacy, sol)
    #[arg(long, default_value = "btc-segwit")]
    pub coin: String,

    /// Custom BIP32 / SLIP-0010 derivation path (overrides preset path and batch range)
    #[arg(long)]
    pub path: Option<String>,

    /// Account index (used with preset paths)
    #[arg(long, default_value_t = 0)]
    pub account: u32,

    /// Change branch index: 0 = receive, 1 = change
    #[arg(long, default_value_t = 0)]
    pub change: u32,

    /// Starting address index for batch derivation
    #[arg(long, default_value_t = 0)]
    pub start: u32,

    /// Ending address index (inclusive) for batch derivation
    #[arg(long)]
    pub end: Option<u32>,

    /// Number of addresses to derive when --end is omitted
    #[arg(long, default_value_t = 5)]
    pub count: u32,

    /// Read optional BIP39 passphrase from stdin (only when mnemonic is not from stdin)
    #[arg(long, conflicts_with = "passphrase")]
    pub passphrase_stdin: bool,

    /// Optional BIP39 passphrase (NOT recommended on argv due to shell history)
    #[arg(long)]
    pub passphrase: Option<String>,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Explicitly reveal private keys, WIFs/keypairs, and xprv (hidden by default)
    #[arg(long, conflicts_with = "no_secrets")]
    pub reveal_secrets: bool,

    /// Explicitly mask secrets (default behavior)
    #[arg(long)]
    pub no_secrets: bool,
}

#[derive(Debug, Serialize)]
struct GenerateJson {
    mode: &'static str,
    word_count: usize,
    entropy_bits: usize,
    mixed_user_entropy: bool,
    secrets_revealed: bool,
    mnemonic: String,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ValidateJson {
    mode: &'static str,
    valid: bool,
    word_count: Option<usize>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct DerivedEntryJson {
    index: u32,
    path: String,
    curve: String,
    address: String,
    public_key: String,
    private_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    wif_or_keypair: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeriveJson {
    mode: &'static str,
    coin: String,
    label: String,
    secrets_revealed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_xpub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_xprv: Option<String>,
    entries: Vec<DerivedEntryJson>,
}

fn read_stdin_trimmed() -> Result<SecretString> {
    let mut buf = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut buf)?;
    Ok(SecretString::new(
        buf.trim_end_matches(&['\r', '\n'][..]).to_owned(),
    ))
}

fn read_mnemonic_source(source: &MnemonicSourceArgs) -> Result<SecretString> {
    if source.mnemonic_stdin {
        return read_stdin_trimmed();
    }
    if let Some(ref path) = source.mnemonic_file {
        let content = Zeroizing::new(fs::read_to_string(path)?);
        return Ok(SecretString::new(content.trim().to_owned()));
    }
    if let Some(ref phrase) = source.mnemonic {
        eprintln!(
            "WARNING: Passing --mnemonic via command-line arguments may leak secrets to shell history or process listings. Prefer --mnemonic-stdin or the TUI."
        );
        return Ok(SecretString::new(phrase.clone()));
    }
    // Fallback: if neither flag given, read from stdin.
    read_stdin_trimmed()
}

fn read_passphrase(args: &DeriveArgs) -> Result<SecretString> {
    if args.passphrase_stdin {
        if args.source.mnemonic_stdin {
            return Err(WalletError::InvalidMnemonic(
                "cannot use both --mnemonic-stdin and --passphrase-stdin".to_owned(),
            ));
        }
        return read_stdin_trimmed();
    }
    if let Some(ref p) = args.passphrase {
        eprintln!(
            "WARNING: Passing --passphrase via command-line arguments may leak secrets to shell history or process listings."
        );
        return Ok(SecretString::new(p.clone()));
    }
    Ok(SecretString::new(String::new()))
}

pub fn run_generate(args: GenerateArgs) -> Result<String> {
    let word_count = WordCount::from_count(args.words)?;
    let user_entropy = if let Some(h) = args.entropy_hex {
        eprintln!(
            "WARNING: Passing --entropy-hex via CLI argv may expose entropy in shell history."
        );
        Some(UserEntropy::Hex(h))
    } else if let Some(d) = args.dice {
        eprintln!("WARNING: Passing --dice via CLI argv may expose entropy in shell history.");
        Some(UserEntropy::Dice(d))
    } else if let Some(c) = args.custom_entropy {
        eprintln!(
            "WARNING: Passing --custom-entropy via CLI argv may expose entropy in shell history."
        );
        Some(UserEntropy::Custom(c))
    } else {
        None
    };

    let mixed = user_entropy.is_some();
    let (mnemonic, warnings) = ParsedMnemonic::generate(word_count, user_entropy.as_ref())?;
    let reveal = args.reveal_secrets && !args.no_secrets;
    let display_phrase = if reveal {
        mnemonic.phrase().expose().to_owned()
    } else {
        mnemonic.masked()
    };

    match args.format {
        OutputFormat::Json => {
            let payload = GenerateJson {
                mode: "OFFLINE / NO-NET",
                word_count: mnemonic.word_count(),
                entropy_bits: word_count.entropy_bits(),
                mixed_user_entropy: mixed,
                secrets_revealed: reveal,
                mnemonic: display_phrase,
                warnings,
            };
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        OutputFormat::Table => {
            let mut out = String::new();
            out.push_str("[OFFLINE / NO-NET] BIP39 Mnemonic Generator\n");
            out.push_str(&format!(
                "Words: {}  |  Entropy: {} bits  |  User entropy mixed: {}\n",
                mnemonic.word_count(),
                word_count.entropy_bits(),
                if mixed {
                    "yes (SHA-256 + OS CSPRNG)"
                } else {
                    "no (OS CSPRNG only)"
                }
            ));
            out.push_str(&format!("Mnemonic: {display_phrase}\n"));
            if !reveal {
                out.push_str(
                    "Note: Mnemonic is masked by default. Re-run with --reveal-secrets or use the interactive TUI to reveal.\n",
                );
            }
            for w in warnings {
                out.push_str(&format!("Warning: {w}\n"));
            }
            Ok(out)
        }
    }
}

pub fn run_validate(args: ValidateArgs) -> (Result<String>, bool) {
    let raw = match read_mnemonic_source(&args.source) {
        Ok(s) => s,
        Err(e) => return (Err(e), false),
    };

    match ParsedMnemonic::parse(raw.expose()) {
        Ok(m) => {
            let out = match args.format {
                OutputFormat::Json => serde_json::to_string_pretty(&ValidateJson {
                    mode: "OFFLINE / NO-NET",
                    valid: true,
                    word_count: Some(m.word_count()),
                    error: None,
                })
                .map_err(WalletError::from),
                OutputFormat::Table => Ok(format!(
                    "[OFFLINE / NO-NET] VALID mnemonic ({} words, checksum OK)\n",
                    m.word_count()
                )),
            };
            (out, true)
        }
        Err(e) => {
            let out = match args.format {
                OutputFormat::Json => serde_json::to_string_pretty(&ValidateJson {
                    mode: "OFFLINE / NO-NET",
                    valid: false,
                    word_count: None,
                    error: Some(e.to_string()),
                })
                .map_err(WalletError::from),
                OutputFormat::Table => Ok(format!("[OFFLINE / NO-NET] INVALID mnemonic: {e}\n")),
            };
            (out, false)
        }
    }
}

pub fn run_derive(args: DeriveArgs) -> Result<String> {
    let profile = CoinProfile::from_str(&args.coin)?;
    let raw_mnemonic = read_mnemonic_source(&args.source)?;
    let mnemonic = ParsedMnemonic::parse(raw_mnemonic.expose())?;
    let passphrase = read_passphrase(&args)?;
    let seed = mnemonic.to_seed(passphrase.expose());

    let batch = if let Some(ref custom) = args.path {
        let parsed = DerivationPath::from_str(custom)?;
        derive_custom_path(seed.expose(), profile, &parsed)?
    } else {
        let end = match args.end {
            Some(e) => e,
            None => {
                if args.count == 0 {
                    return Err(WalletError::InvalidBatchRange {
                        start: args.start,
                        end: args.start,
                        reason: "--count must be at least 1".to_owned(),
                    });
                }
                args.start.saturating_add(args.count - 1)
            }
        };
        derive_profile_batch(
            seed.expose(),
            profile,
            args.account,
            args.change,
            args.start,
            end,
        )?
    };

    let reveal = args.reveal_secrets && !args.no_secrets;
    format_batch(&batch, args.format, reveal)
}

fn format_batch(batch: &DerivationBatch, format: OutputFormat, reveal: bool) -> Result<String> {
    match format {
        OutputFormat::Json => {
            let json = DeriveJson {
                mode: "OFFLINE / NO-NET",
                coin: batch.profile.id().to_owned(),
                label: batch.profile.label().to_owned(),
                secrets_revealed: reveal,
                account_path: batch.account_path.clone(),
                account_xpub: batch.account_xpub.clone(),
                account_xprv: batch.account_xprv.as_ref().map(|x| {
                    if reveal {
                        x.expose().to_owned()
                    } else {
                        REDACTED.to_owned()
                    }
                }),
                entries: batch
                    .entries
                    .iter()
                    .map(|e| DerivedEntryJson {
                        index: e.index,
                        path: e.path.clone(),
                        curve: e.curve.to_string(),
                        address: e.address.clone(),
                        public_key: e.public_key.clone(),
                        private_key: if reveal {
                            e.private_key.expose().to_owned()
                        } else {
                            REDACTED.to_owned()
                        },
                        wif_or_keypair: e.wif_or_keypair.as_ref().map(|w| {
                            if reveal {
                                w.expose().to_owned()
                            } else {
                                REDACTED.to_owned()
                            }
                        }),
                    })
                    .collect(),
            };
            Ok(serde_json::to_string_pretty(&json)?)
        }
        OutputFormat::Table => {
            let mut out = String::new();
            out.push_str(&format!("[OFFLINE / NO-NET] {}\n", batch.profile.label()));
            if let Some(ref ap) = batch.account_path {
                out.push_str(&format!("Account path: {ap}\n"));
            }
            if let Some(ref xpub) = batch.account_xpub {
                out.push_str(&format!("Account xpub: {xpub}\n"));
            }
            if let Some(ref xprv) = batch.account_xprv {
                let val = if reveal { xprv.expose() } else { REDACTED };
                out.push_str(&format!("Account xprv: {val}\n"));
            }
            out.push('\n');
            out.push_str(&format!(
                "{:<6} {:<20} {:<46} {:<18}\n",
                "INDEX", "PATH", "ADDRESS", "PRIVATE KEY"
            ));
            out.push_str(&"-".repeat(94));
            out.push('\n');
            for e in &batch.entries {
                let pk = if reveal {
                    e.private_key.expose()
                } else {
                    REDACTED
                };
                out.push_str(&format!(
                    "{:<6} {:<20} {:<46} {}\n",
                    e.index, e.path, e.address, pk
                ));
                if reveal && let Some(ref wif) = e.wif_or_keypair {
                    let key_label = if batch.profile == CoinProfile::Solana {
                        "Keypair (Base58)"
                    } else {
                        "WIF"
                    };
                    out.push_str(&format!("       {key_label}: {}\n", wif.expose()));
                }
            }
            if !reveal {
                out.push_str(
                    "\nNote: Private keys are redacted by default. Pass --reveal-secrets to display them.\n",
                );
            }
            Ok(out)
        }
    }
}
