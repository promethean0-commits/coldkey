use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::secret::SecretVec;
use crate::error::{Result, WalletError};

/// Domain separator for combining OS CSPRNG entropy with optional user entropy.
const ENTROPY_DOMAIN: &[u8] = b"coldkey-entropy-v1";

/// Recommended minimum dice rolls for 128 bits of entropy (128 / log2(6) ~= 49.5).
const MIN_RECOMMENDED_DICE_ROLLS: usize = 50;

/// Supported BIP39 mnemonic word counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum WordCount {
    W12 = 12,
    W15 = 15,
    W18 = 18,
    W21 = 21,
    #[default]
    W24 = 24,
}

impl WordCount {
    pub const ALL: [WordCount; 5] = [Self::W12, Self::W15, Self::W18, Self::W21, Self::W24];

    pub fn from_count(count: usize) -> Result<Self> {
        match count {
            12 => Ok(Self::W12),
            15 => Ok(Self::W15),
            18 => Ok(Self::W18),
            21 => Ok(Self::W21),
            24 => Ok(Self::W24),
            other => Err(WalletError::InvalidWordCount(other)),
        }
    }

    pub fn words(self) -> usize {
        self as usize
    }

    pub fn entropy_bits(self) -> usize {
        match self {
            Self::W12 => 128,
            Self::W15 => 160,
            Self::W18 => 192,
            Self::W21 => 224,
            Self::W24 => 256,
        }
    }

    pub fn entropy_bytes(self) -> usize {
        self.entropy_bits() / 8
    }

    pub fn next(self) -> Self {
        match self {
            Self::W12 => Self::W15,
            Self::W15 => Self::W18,
            Self::W18 => Self::W21,
            Self::W21 => Self::W24,
            Self::W24 => Self::W12,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::W12 => Self::W24,
            Self::W15 => Self::W12,
            Self::W18 => Self::W15,
            Self::W21 => Self::W18,
            Self::W24 => Self::W21,
        }
    }
}

/// Optional user-supplied entropy input mixed with OS CSPRNG bytes.
///
/// Mixing formula:
/// `SHA-256("coldkey-entropy-v1" || len_be64(os) || os || len_be64(user) || user)`
/// truncated to the target entropy size (16..=32 bytes).
///
/// Because OS CSPRNG bytes are always included, weak or biased user input
/// can never reduce entropy below the OS CSPRNG baseline.
#[derive(Clone)]
pub enum UserEntropy {
    /// Hex-encoded bytes (whitespace and optional `0x` prefix ignored).
    Hex(String),
    /// Casino/six-sided dice rolls (`1`-`6`; whitespace, commas, hyphens ignored).
    Dice(String),
    /// Freeform user seed material (UTF-8 bytes, must be non-empty).
    Custom(String),
}

impl std::fmt::Debug for UserEntropy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hex(_) => f.write_str("UserEntropy::Hex([REDACTED])"),
            Self::Dice(_) => f.write_str("UserEntropy::Dice([REDACTED])"),
            Self::Custom(_) => f.write_str("UserEntropy::Custom([REDACTED])"),
        }
    }
}

/// Parses and validates optional user entropy, returning raw bytes and any non-fatal warnings.
pub fn parse_user_entropy(input: &UserEntropy) -> Result<(SecretVec, Vec<String>)> {
    let mut warnings = Vec::new();
    match input {
        UserEntropy::Hex(raw) => {
            let mut cleaned = Zeroizing::new(
                raw.chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect::<String>(),
            );
            if let Some(stripped) = cleaned
                .strip_prefix("0x")
                .or_else(|| cleaned.strip_prefix("0X"))
            {
                let owned = stripped.to_owned();
                *cleaned = owned;
            }
            if cleaned.is_empty() {
                return Err(WalletError::InvalidEntropy(
                    "hex entropy input is empty".to_owned(),
                ));
            }
            if !cleaned.len().is_multiple_of(2) {
                return Err(WalletError::InvalidEntropy(
                    "hex entropy input must have an even number of characters".to_owned(),
                ));
            }
            let bytes = hex::decode(cleaned.as_str()).map_err(|e| {
                WalletError::InvalidEntropy(format!("invalid hex character in entropy: {e}"))
            })?;
            if bytes.len() < 16 {
                warnings.push(
                    "User hex entropy is under 128 bits; mixed with OS CSPRNG so baseline strength is preserved."
                        .to_owned(),
                );
            }
            Ok((SecretVec::new(bytes), warnings))
        }
        UserEntropy::Dice(raw) => {
            let mut rolls = Zeroizing::new(Vec::new());
            for ch in raw.chars() {
                if ch.is_ascii_whitespace() || ch == ',' || ch == '-' {
                    continue;
                }
                if matches!(ch, '1'..='6') {
                    rolls.push(ch as u8);
                } else {
                    return Err(WalletError::InvalidEntropy(format!(
                        "dice input must contain only digits 1-6 (found '{ch}')"
                    )));
                }
            }
            if rolls.is_empty() {
                return Err(WalletError::InvalidEntropy(
                    "dice entropy input is empty".to_owned(),
                ));
            }
            if rolls.len() < MIN_RECOMMENDED_DICE_ROLLS {
                warnings.push(format!(
                    "Only {} dice rolls supplied (< {MIN_RECOMMENDED_DICE_ROLLS} recommended for 128 bits); mixed with OS CSPRNG so baseline strength is preserved.",
                    rolls.len()
                ));
            }
            Ok((SecretVec::new(rolls.to_vec()), warnings))
        }
        UserEntropy::Custom(raw) => {
            if raw.is_empty() {
                return Err(WalletError::InvalidEntropy(
                    "custom entropy input is empty".to_owned(),
                ));
            }
            warnings.push(
                "Custom user seed material mixed with OS CSPRNG via domain-separated SHA-256."
                    .to_owned(),
            );
            Ok((SecretVec::new(raw.as_bytes().to_vec()), warnings))
        }
    }
}

/// Reads cryptographically secure random bytes directly from the OS CSPRNG.
pub fn generate_os_entropy(len: usize) -> Result<SecretVec> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| WalletError::Rng(e.to_string()))?;
    Ok(SecretVec::new(buf))
}

/// Deterministically mixes OS entropy and user entropy using domain-separated SHA-256.
pub fn mix_entropy(os_entropy: &[u8], user_entropy: &[u8], target_len: usize) -> Result<SecretVec> {
    if target_len > 32 || target_len == 0 {
        return Err(WalletError::InvalidEntropy(format!(
            "target entropy length {target_len} must be between 1 and 32 bytes"
        )));
    }
    let mut hasher = Sha256::new();
    hasher.update(ENTROPY_DOMAIN);
    hasher.update((os_entropy.len() as u64).to_be_bytes());
    hasher.update(os_entropy);
    hasher.update((user_entropy.len() as u64).to_be_bytes());
    hasher.update(user_entropy);
    let digest = Zeroizing::new(hasher.finalize());
    Ok(SecretVec::new(digest[..target_len].to_vec()))
}

/// Generates entropy for the specified mnemonic word count, optionally mixing user entropy.
pub fn generate_entropy(
    word_count: WordCount,
    user_input: Option<&UserEntropy>,
) -> Result<(SecretVec, Vec<String>)> {
    let target_len = word_count.entropy_bytes();
    let os_entropy = generate_os_entropy(target_len)?;
    match user_input {
        None => Ok((os_entropy, Vec::new())),
        Some(input) => {
            let (user_bytes, warnings) = parse_user_entropy(input)?;
            let mixed = mix_entropy(os_entropy.as_slice(), user_bytes.as_slice(), target_len)?;
            Ok((mixed, warnings))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_count_sizes() {
        assert_eq!(WordCount::W12.entropy_bytes(), 16);
        assert_eq!(WordCount::W15.entropy_bytes(), 20);
        assert_eq!(WordCount::W18.entropy_bytes(), 24);
        assert_eq!(WordCount::W21.entropy_bytes(), 28);
        assert_eq!(WordCount::W24.entropy_bytes(), 32);
        assert!(WordCount::from_count(13).is_err());
    }

    #[test]
    fn parse_hex_entropy_and_errors() {
        let (parsed, warnings) =
            parse_user_entropy(&UserEntropy::Hex("0x0011 2233\n44556677".to_owned())).unwrap();
        assert_eq!(
            parsed.as_slice(),
            &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
        );
        assert!(!warnings.is_empty());

        assert!(parse_user_entropy(&UserEntropy::Hex("abc".to_owned())).is_err());
        assert!(parse_user_entropy(&UserEntropy::Hex("zz".to_owned())).is_err());
        assert!(parse_user_entropy(&UserEntropy::Hex("   ".to_owned())).is_err());
    }

    #[test]
    fn parse_dice_entropy_and_errors() {
        let (parsed, warnings) =
            parse_user_entropy(&UserEntropy::Dice("123456 123-456,123".to_owned())).unwrap();
        assert_eq!(parsed.as_slice(), b"123456123456123");
        assert!(!warnings.is_empty());

        assert!(parse_user_entropy(&UserEntropy::Dice("1237".to_owned())).is_err());
        assert!(parse_user_entropy(&UserEntropy::Dice("".to_owned())).is_err());

        let fifty = "123456".repeat(9);
        let (_, no_warn) = parse_user_entropy(&UserEntropy::Dice(fifty)).unwrap();
        assert!(no_warn.is_empty());
    }

    #[test]
    fn mix_entropy_is_deterministic_and_sensitive_to_both_inputs() {
        let os1 = [0x11u8; 32];
        let os2 = [0x22u8; 32];
        let u1 = b"123456";
        let u2 = b"123455";

        let a = mix_entropy(&os1, u1, 32).unwrap();
        let b = mix_entropy(&os1, u1, 32).unwrap();
        let c = mix_entropy(&os2, u1, 32).unwrap();
        let d = mix_entropy(&os1, u2, 32).unwrap();

        assert_eq!(a.as_slice(), b.as_slice());
        assert_ne!(a.as_slice(), c.as_slice());
        assert_ne!(a.as_slice(), d.as_slice());

        let trunc = mix_entropy(&os1, u1, 16).unwrap();
        assert_eq!(trunc.as_slice(), &a.as_slice()[..16]);
    }

    #[test]
    fn generate_entropy_produces_requested_length() {
        for wc in WordCount::ALL {
            let (ent, warnings) = generate_entropy(wc, None).unwrap();
            assert_eq!(ent.len(), wc.entropy_bytes());
            assert!(warnings.is_empty());
        }
    }
}
