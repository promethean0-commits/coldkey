use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::address::{
    btc_p2pkh, btc_p2sh_p2wpkh, btc_p2tr, btc_p2wpkh, encode_wif_compressed,
    eth_eip55_from_uncompressed, ltc_p2pkh, ltc_p2wpkh, sol_address,
};
use crate::crypto::bip32::{
    ExtendedPrivateKey, ExtendedPublicKey, YPRV_VERSION, YPUB_VERSION, ZPRV_VERSION, ZPUB_VERSION,
};
use crate::crypto::path::{ChildNumber, DerivationPath, validate_batch_range};
use crate::crypto::secret::SecretString;
use crate::crypto::slip10::Ed25519ExtendedKey;
use crate::error::{Result, WalletError};

/// Elliptic curve used by a coin derivation profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Curve {
    Secp256k1,
    Ed25519,
}

impl fmt::Display for Curve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secp256k1 => f.write_str("secp256k1 (BIP32)"),
            Self::Ed25519 => f.write_str("Ed25519 (SLIP-0010)"),
        }
    }
}

/// Built-in multi-coin derivation profile presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum CoinProfile {
    #[default]
    BitcoinSegwit,
    BitcoinTaproot,
    BitcoinNestedSegwit,
    BitcoinLegacy,
    Ethereum,
    LitecoinSegwit,
    LitecoinLegacy,
    Solana,
}

impl CoinProfile {
    pub const ALL: [CoinProfile; 8] = [
        Self::BitcoinSegwit,
        Self::BitcoinTaproot,
        Self::BitcoinNestedSegwit,
        Self::BitcoinLegacy,
        Self::Ethereum,
        Self::LitecoinSegwit,
        Self::LitecoinLegacy,
        Self::Solana,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::BitcoinSegwit => "btc-segwit",
            Self::BitcoinTaproot => "btc-taproot",
            Self::BitcoinNestedSegwit => "btc-nested",
            Self::BitcoinLegacy => "btc-legacy",
            Self::Ethereum => "eth",
            Self::LitecoinSegwit => "ltc-segwit",
            Self::LitecoinLegacy => "ltc-legacy",
            Self::Solana => "sol",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::BitcoinSegwit => "Bitcoin Native SegWit (BIP84)",
            Self::BitcoinTaproot => "Bitcoin Taproot (BIP86)",
            Self::BitcoinNestedSegwit => "Bitcoin Nested SegWit (BIP49)",
            Self::BitcoinLegacy => "Bitcoin Legacy (BIP44)",
            Self::Ethereum => "Ethereum / EVM (BIP44)",
            Self::LitecoinSegwit => "Litecoin Native SegWit (BIP84)",
            Self::LitecoinLegacy => "Litecoin Legacy (BIP44)",
            Self::Solana => "Solana (SLIP-0010 Ed25519)",
        }
    }

    pub fn ticker(self) -> &'static str {
        match self {
            Self::BitcoinSegwit
            | Self::BitcoinTaproot
            | Self::BitcoinNestedSegwit
            | Self::BitcoinLegacy => "BTC",
            Self::Ethereum => "ETH",
            Self::LitecoinSegwit | Self::LitecoinLegacy => "LTC",
            Self::Solana => "SOL",
        }
    }

    pub fn curve(self) -> Curve {
        match self {
            Self::Solana => Curve::Ed25519,
            _ => Curve::Secp256k1,
        }
    }

    /// Standard BIP44/49/84/86 account path (e.g. `m/84'/0'/0'`).
    pub fn account_path(self, account: u32) -> Result<DerivationPath> {
        let purpose = match self {
            Self::BitcoinSegwit | Self::LitecoinSegwit => 84,
            Self::BitcoinTaproot => 86,
            Self::BitcoinNestedSegwit => 49,
            Self::BitcoinLegacy | Self::Ethereum | Self::LitecoinLegacy | Self::Solana => 44,
        };
        let coin = match self {
            Self::BitcoinSegwit
            | Self::BitcoinTaproot
            | Self::BitcoinNestedSegwit
            | Self::BitcoinLegacy => 0,
            Self::LitecoinSegwit | Self::LitecoinLegacy => 2,
            Self::Ethereum => 60,
            Self::Solana => 501,
        };
        Ok(DerivationPath::from_segments(vec![
            ChildNumber::hardened(purpose)?,
            ChildNumber::hardened(coin)?,
            ChildNumber::hardened(account)?,
        ]))
    }

    /// Full path for a given address index in this preset.
    ///
    /// For Solana (`SLIP-0010`), index steps the hardened account (`m/44'/501'/i'/0'`),
    /// matching Phantom/Solflare/Ledger conventions.
    pub fn index_path(self, account: u32, change: u32, index: u32) -> Result<DerivationPath> {
        match self {
            Self::Solana => Ok(DerivationPath::from_segments(vec![
                ChildNumber::hardened(44)?,
                ChildNumber::hardened(501)?,
                ChildNumber::hardened(index)?,
                ChildNumber::hardened(change)?,
            ])),
            _ => {
                let mut segs = self.account_path(account)?.segments().to_vec();
                segs.push(ChildNumber::normal(change)?);
                segs.push(ChildNumber::normal(index)?);
                Ok(DerivationPath::from_segments(segs))
            }
        }
    }

    /// Human-readable template shown in TUI / CLI help.
    pub fn path_template(self) -> &'static str {
        match self {
            Self::BitcoinSegwit => "m/84'/0'/0'/0/i",
            Self::BitcoinTaproot => "m/86'/0'/0'/0/i",
            Self::BitcoinNestedSegwit => "m/49'/0'/0'/0/i",
            Self::BitcoinLegacy => "m/44'/0'/0'/0/i",
            Self::Ethereum => "m/44'/60'/0'/0/i",
            Self::LitecoinSegwit => "m/84'/2'/0'/0/i",
            Self::LitecoinLegacy => "m/44'/2'/0'/0/i",
            Self::Solana => "m/44'/501'/i'/0'",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|c| *c == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|c| *c == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

impl FromStr for CoinProfile {
    type Err = WalletError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "btc-segwit" | "btc" | "btc-84" | "bip84" => Ok(Self::BitcoinSegwit),
            "btc-taproot" | "taproot" | "btc-86" | "bip86" => Ok(Self::BitcoinTaproot),
            "btc-nested" | "btc-49" | "bip49" => Ok(Self::BitcoinNestedSegwit),
            "btc-legacy" | "btc-44" => Ok(Self::BitcoinLegacy),
            "eth" | "ethereum" | "evm" => Ok(Self::Ethereum),
            "ltc-segwit" | "ltc" | "ltc-84" => Ok(Self::LitecoinSegwit),
            "ltc-legacy" | "ltc-44" => Ok(Self::LitecoinLegacy),
            "sol" | "solana" => Ok(Self::Solana),
            other => Err(WalletError::InvalidPath(format!(
                "unknown coin profile '{other}'; expected one of: btc-segwit, btc-taproot, btc-nested, btc-legacy, eth, ltc-segwit, ltc-legacy, sol"
            ))),
        }
    }
}

/// A single derived address/keypair record (private fields wrapped in `SecretString`).
#[derive(Debug, Clone)]
pub struct DerivedEntry {
    pub index: u32,
    pub path: String,
    pub address: String,
    pub public_key: String,
    pub private_key: SecretString,
    pub wif_or_keypair: Option<SecretString>,
    pub curve: Curve,
}

/// Results of deriving a batch of addresses along with optional account extended keys
/// and watch-only wallet metadata.
#[derive(Debug, Clone)]
pub struct DerivationBatch {
    pub profile: CoinProfile,
    pub master_fingerprint: Option<String>,
    pub account_path: Option<String>,
    pub account_xpub: Option<String>,
    pub account_xprv: Option<SecretString>,
    pub slip132_xpub: Option<String>,
    pub slip132_xprv: Option<SecretString>,
    pub output_descriptor: Option<String>,
    pub entries: Vec<DerivedEntry>,
}

/// Formats a public Bitcoin output descriptor for a standard account xpub (receive branch `/0/*` or `/1/*`).
fn bitcoin_output_descriptor(
    profile: CoinProfile,
    master_fp: &str,
    account: u32,
    change: u32,
    xpub: &str,
) -> Option<String> {
    match profile {
        CoinProfile::BitcoinSegwit => Some(format!(
            "wpkh([{master_fp}/84h/0h/{account}h]{xpub}/{change}/*)"
        )),
        CoinProfile::BitcoinTaproot => Some(format!(
            "tr([{master_fp}/86h/0h/{account}h]{xpub}/{change}/*)"
        )),
        CoinProfile::BitcoinNestedSegwit => Some(format!(
            "sh(wpkh([{master_fp}/49h/0h/{account}h]{xpub}/{change}/*))"
        )),
        CoinProfile::BitcoinLegacy => Some(format!(
            "pkh([{master_fp}/44h/0h/{account}h]{xpub}/{change}/*)"
        )),
        _ => None,
    }
}

/// Returns the SLIP-0132 `(xpub_version, xprv_version)` pair for profiles with dedicated prefixes.
fn slip132_versions(profile: CoinProfile) -> Option<([u8; 4], [u8; 4])> {
    match profile {
        CoinProfile::BitcoinSegwit => Some((ZPUB_VERSION, ZPRV_VERSION)),
        CoinProfile::BitcoinNestedSegwit => Some((YPUB_VERSION, YPRV_VERSION)),
        _ => None,
    }
}

/// Returns the SLIP-0132 human-readable prefixes (e.g. `("zpub", "zprv")`) when applicable.
pub fn slip132_prefixes(profile: CoinProfile) -> Option<(&'static str, &'static str)> {
    match profile {
        CoinProfile::BitcoinSegwit => Some(("zpub", "zprv")),
        CoinProfile::BitcoinNestedSegwit => Some(("ypub", "yprv")),
        _ => None,
    }
}

fn entry_from_secp(
    index: u32,
    path: &DerivationPath,
    profile: CoinProfile,
    key: &ExtendedPrivateKey,
) -> Result<DerivedEntry> {
    let pub_compressed = key.public_key_compressed()?;
    let priv_bytes = key.private_key_bytes();
    let priv_hex = Zeroizing::new(hex::encode(priv_bytes.expose()));

    let (address, wif) = match profile {
        CoinProfile::BitcoinSegwit => (
            btc_p2wpkh(&pub_compressed)?,
            Some(encode_wif_compressed(0x80, priv_bytes.expose())),
        ),
        CoinProfile::BitcoinTaproot => (
            btc_p2tr(&key.public_point()?)?,
            Some(encode_wif_compressed(0x80, priv_bytes.expose())),
        ),
        CoinProfile::BitcoinNestedSegwit => (
            btc_p2sh_p2wpkh(&pub_compressed),
            Some(encode_wif_compressed(0x80, priv_bytes.expose())),
        ),
        CoinProfile::BitcoinLegacy => (
            btc_p2pkh(&pub_compressed),
            Some(encode_wif_compressed(0x80, priv_bytes.expose())),
        ),
        CoinProfile::Ethereum => {
            let uncompressed = key.public_key_uncompressed()?;
            (eth_eip55_from_uncompressed(&uncompressed), None)
        }
        CoinProfile::LitecoinSegwit => (
            ltc_p2wpkh(&pub_compressed)?,
            Some(encode_wif_compressed(0xb0, priv_bytes.expose())),
        ),
        CoinProfile::LitecoinLegacy => (
            ltc_p2pkh(&pub_compressed),
            Some(encode_wif_compressed(0xb0, priv_bytes.expose())),
        ),
        CoinProfile::Solana => {
            return Err(WalletError::Derivation(
                "internal error: Solana requires Ed25519 curve".to_owned(),
            ));
        }
    };

    let private_key = if profile == CoinProfile::Ethereum {
        SecretString::new(format!("0x{}", priv_hex.as_str()))
    } else {
        SecretString::new(priv_hex.to_string())
    };

    Ok(DerivedEntry {
        index,
        path: path.to_string(),
        address,
        public_key: hex::encode(pub_compressed),
        private_key,
        wif_or_keypair: wif,
        curve: Curve::Secp256k1,
    })
}

fn entry_from_ed25519(index: u32, path: &DerivationPath, key: &Ed25519ExtendedKey) -> DerivedEntry {
    let pub_bytes = key.public_key_bytes();
    let priv_bytes = key.private_key_bytes();
    let address = sol_address(&pub_bytes);
    DerivedEntry {
        index,
        path: path.to_string(),
        address: address.clone(),
        public_key: address,
        private_key: SecretString::new(hex::encode(priv_bytes.expose())),
        wif_or_keypair: Some(key.solana_keypair_base58()),
        curve: Curve::Ed25519,
    }
}

/// Derives a preset batch of addresses for `index` in `start..=end`.
pub fn derive_profile_batch(
    seed: &[u8; 64],
    profile: CoinProfile,
    account: u32,
    change: u32,
    start: u32,
    end: u32,
) -> Result<DerivationBatch> {
    validate_batch_range(start, end)?;

    match profile.curve() {
        Curve::Secp256k1 => {
            let master = ExtendedPrivateKey::from_seed(seed)?;
            let master_fp = master.fingerprint_hex()?;
            let acct_path = profile.account_path(account)?;
            let acct_key = master.derive_path(&acct_path)?;
            let change_key = acct_key.derive_child(ChildNumber::normal(change)?)?;

            let mut entries = Vec::with_capacity((end - start + 1) as usize);
            for i in start..=end {
                let child = change_key.derive_child(ChildNumber::normal(i)?)?;
                let full_path = profile.index_path(account, change, i)?;
                entries.push(entry_from_secp(i, &full_path, profile, &child)?);
            }

            let account_xpub = acct_key.to_xpub()?;
            let descriptor =
                bitcoin_output_descriptor(profile, &master_fp, account, change, &account_xpub);
            let (slip132_xpub, slip132_xprv) = match slip132_versions(profile) {
                Some((pub_ver, prv_ver)) => (
                    Some(acct_key.to_xpub_with_version(pub_ver)?),
                    Some(acct_key.to_xprv_with_version(prv_ver)),
                ),
                None => (None, None),
            };

            Ok(DerivationBatch {
                profile,
                master_fingerprint: Some(master_fp),
                account_path: Some(acct_path.to_string()),
                account_xpub: Some(account_xpub),
                account_xprv: Some(acct_key.to_xprv()),
                slip132_xpub,
                slip132_xprv,
                output_descriptor: descriptor,
                entries,
            })
        }
        Curve::Ed25519 => {
            let master = Ed25519ExtendedKey::from_seed(seed)?;
            let mut entries = Vec::with_capacity((end - start + 1) as usize);
            for i in start..=end {
                let full_path = profile.index_path(account, change, i)?;
                let child = master.derive_path(&full_path)?;
                entries.push(entry_from_ed25519(i, &full_path, &child));
            }

            Ok(DerivationBatch {
                profile,
                master_fingerprint: None,
                account_path: None,
                account_xpub: None,
                account_xprv: None,
                slip132_xpub: None,
                slip132_xprv: None,
                output_descriptor: None,
                entries,
            })
        }
    }
}

/// Derives a single exact custom path (secp256k1 BIP32 or Ed25519 SLIP-0010).
pub fn derive_custom_path(
    seed: &[u8; 64],
    profile: CoinProfile,
    path: &DerivationPath,
) -> Result<DerivationBatch> {
    match profile.curve() {
        Curve::Secp256k1 => {
            let master = ExtendedPrivateKey::from_seed(seed)?;
            let master_fp = master.fingerprint_hex()?;
            let derived = master.derive_path(path)?;
            let index = path.segments().last().map(|s| s.index()).unwrap_or(0);
            let entry = entry_from_secp(index, path, profile, &derived)?;
            let (slip132_xpub, slip132_xprv) = match slip132_versions(profile) {
                Some((pub_ver, prv_ver)) => (
                    Some(derived.to_xpub_with_version(pub_ver)?),
                    Some(derived.to_xprv_with_version(prv_ver)),
                ),
                None => (None, None),
            };
            Ok(DerivationBatch {
                profile,
                master_fingerprint: Some(master_fp),
                account_path: Some(path.to_string()),
                account_xpub: Some(derived.to_xpub()?),
                account_xprv: Some(derived.to_xprv()),
                slip132_xpub,
                slip132_xprv,
                output_descriptor: None,
                entries: vec![entry],
            })
        }
        Curve::Ed25519 => {
            path.ensure_all_hardened()?;
            let master = Ed25519ExtendedKey::from_seed(seed)?;
            let derived = master.derive_path(path)?;
            let index = path.segments().last().map(|s| s.index()).unwrap_or(0);
            let entry = entry_from_ed25519(index, path, &derived);
            Ok(DerivationBatch {
                profile,
                master_fingerprint: None,
                account_path: Some(path.to_string()),
                account_xpub: None,
                account_xprv: None,
                slip132_xpub: None,
                slip132_xprv: None,
                output_descriptor: None,
                entries: vec![entry],
            })
        }
    }
}

/// A single address/public-key record derived solely from an extended public key (`xpub`/`ypub`/`zpub`).
#[derive(Debug, Clone)]
pub struct WatchEntry {
    pub index: u32,
    pub relative_path: String,
    pub address: String,
    pub public_key: String,
}

/// Results of watch-only derivation (zero private keys or mnemonic touched).
#[derive(Debug, Clone)]
pub struct WatchBatch {
    pub profile: CoinProfile,
    pub xpub_fingerprint: String,
    pub entries: Vec<WatchEntry>,
}

/// Infers a default `CoinProfile` from a SLIP-0132 extended public key version prefix when omitted.
pub fn infer_profile_from_xpub(xpub: &ExtendedPublicKey) -> CoinProfile {
    let ver = xpub.version();
    if ver == ZPUB_VERSION {
        CoinProfile::BitcoinSegwit
    } else if ver == YPUB_VERSION {
        CoinProfile::BitcoinNestedSegwit
    } else {
        CoinProfile::BitcoinSegwit
    }
}

/// Derives non-hardened child addresses from an account-level `ExtendedPublicKey` along `change/i`.
///
/// Ed25519 (Solana) is rejected because SLIP-0010 Ed25519 requires hardened-only derivation.
pub fn derive_watch_batch(
    account_xpub: &ExtendedPublicKey,
    profile: CoinProfile,
    change: u32,
    start: u32,
    end: u32,
) -> Result<WatchBatch> {
    if profile.curve() != Curve::Secp256k1 {
        return Err(WalletError::Derivation(
            "watch-only xpub derivation is only supported for secp256k1 coins (Solana Ed25519 requires hardened derivation)"
                .to_owned(),
        ));
    }
    validate_batch_range(start, end)?;

    let change_key = account_xpub.derive_child(ChildNumber::normal(change)?)?;
    let mut entries = Vec::with_capacity((end - start + 1) as usize);

    for i in start..=end {
        let child = change_key.derive_child(ChildNumber::normal(i)?)?;
        let pub_compressed = child.public_key_compressed();
        let address = match profile {
            CoinProfile::BitcoinSegwit => btc_p2wpkh(&pub_compressed)?,
            CoinProfile::BitcoinTaproot => btc_p2tr(&child.public_point()?)?,
            CoinProfile::BitcoinNestedSegwit => btc_p2sh_p2wpkh(&pub_compressed),
            CoinProfile::BitcoinLegacy => btc_p2pkh(&pub_compressed),
            CoinProfile::Ethereum => eth_eip55_from_uncompressed(&child.public_key_uncompressed()?),
            CoinProfile::LitecoinSegwit => ltc_p2wpkh(&pub_compressed)?,
            CoinProfile::LitecoinLegacy => ltc_p2pkh(&pub_compressed),
            CoinProfile::Solana => unreachable!("guarded above"),
        };
        entries.push(WatchEntry {
            index: i,
            relative_path: format!("m/{change}/{i}"),
            address,
            public_key: hex::encode(pub_compressed),
        });
    }

    Ok(WatchBatch {
        profile,
        xpub_fingerprint: account_xpub.fingerprint_hex(),
        entries,
    })
}
