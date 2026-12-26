use bip39::{Language, Mnemonic};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::crypto::entropy::{UserEntropy, WordCount, generate_entropy};
use crate::crypto::secret::{SecretBytes, SecretString};
use crate::error::{Result, WalletError};

/// Validated BIP39 English mnemonic with zeroizing accessors.
pub struct ParsedMnemonic {
    inner: Mnemonic,
}

impl std::fmt::Debug for ParsedMnemonic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ParsedMnemonic([REDACTED; {} words])", self.word_count())
    }
}

impl ParsedMnemonic {
    /// Generates a new mnemonic using OS CSPRNG, optionally mixed with user entropy.
    pub fn generate(
        word_count: WordCount,
        user_entropy: Option<&UserEntropy>,
    ) -> Result<(Self, Vec<String>)> {
        let (entropy, warnings) = generate_entropy(word_count, user_entropy)?;
        let mnemonic = Self::from_entropy(entropy.as_slice())?;
        Ok((mnemonic, warnings))
    }

    /// Constructs a mnemonic directly from raw entropy bytes (16, 20, 24, 28, or 32 bytes).
    pub fn from_entropy(entropy: &[u8]) -> Result<Self> {
        let inner = Mnemonic::from_entropy_in(Language::English, entropy)
            .map_err(|e| WalletError::InvalidEntropy(format!("cannot encode entropy: {e}")))?;
        Ok(Self { inner })
    }

    /// Validates and parses an existing BIP39 English mnemonic with full checksum verification.
    pub fn parse(raw: &str) -> Result<Self> {
        let normalized_words: Zeroizing<Vec<String>> = Zeroizing::new(
            raw.nfkd()
                .collect::<String>()
                .split_whitespace()
                .map(|w| w.to_ascii_lowercase())
                .collect(),
        );

        let count = normalized_words.len();
        if count == 0 {
            return Err(WalletError::InvalidMnemonic(
                "mnemonic phrase is empty".to_owned(),
            ));
        }
        if !matches!(count, 12 | 15 | 18 | 21 | 24) {
            return Err(WalletError::InvalidMnemonic(format!(
                "expected 12, 15, 18, 21, or 24 words, got {count}"
            )));
        }

        // Check each word individually first so diagnostics give exact 1-based positions
        // without echoing secret words back in the error string.
        for (idx, word) in normalized_words.iter().enumerate() {
            if Language::English.find_word(word).is_none() {
                return Err(WalletError::InvalidMnemonic(format!(
                    "word #{} is not in the BIP39 English wordlist",
                    idx + 1
                )));
            }
        }

        let joined = Zeroizing::new(normalized_words.join(" "));
        let inner = Mnemonic::parse_in_normalized(Language::English, joined.as_str()).map_err(
            |e| match e {
                bip39::Error::InvalidChecksum => {
                    WalletError::InvalidMnemonic("invalid BIP39 checksum".to_owned())
                }
                bip39::Error::BadWordCount(n) => {
                    WalletError::InvalidMnemonic(format!("invalid word count {n}"))
                }
                bip39::Error::UnknownWord(idx) => WalletError::InvalidMnemonic(format!(
                    "word #{} is not in the BIP39 English wordlist",
                    idx + 1
                )),
                other => WalletError::InvalidMnemonic(other.to_string()),
            },
        )?;

        Ok(Self { inner })
    }

    pub fn word_count(&self) -> usize {
        self.inner.word_count()
    }

    /// Returns the space-separated mnemonic phrase wrapped in `SecretString`.
    pub fn phrase(&self) -> SecretString {
        let joined = self.inner.words().collect::<Vec<_>>().join(" ");
        SecretString::new(joined)
    }

    /// Returns a masked placeholder preserving only the word count.
    pub fn masked(&self) -> String {
        std::iter::repeat_n("••••", self.word_count())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Derives the 64-byte BIP39 seed using PBKDF2-HMAC-SHA512 (2048 rounds) with NFKD passphrase.
    pub fn to_seed(&self, passphrase: &str) -> SecretBytes<64> {
        let normalized_pass: Zeroizing<String> = Zeroizing::new(passphrase.nfkd().collect());
        let seed = self.inner.to_seed_normalized(normalized_pass.as_str());
        SecretBytes::new(seed)
    }

    /// Returns the underlying raw entropy bytes encoded as lowercase hex.
    pub fn entropy_hex(&self) -> SecretString {
        let ent = Zeroizing::new(self.inner.to_entropy());
        SecretString::new(hex::encode(ent.as_slice()))
    }

    /// Returns the checksum byte of the mnemonic.
    pub fn checksum(&self) -> u8 {
        self.inner.checksum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip39_zero_entropy_vector() {
        let entropy = [0u8; 16];
        let m = ParsedMnemonic::from_entropy(&entropy).unwrap();
        assert_eq!(m.word_count(), 12);
        assert_eq!(
            m.phrase().expose(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        let seed = m.to_seed("TREZOR");
        assert_eq!(
            hex::encode(seed.expose()),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
    }

    #[test]
    fn parse_handles_whitespace_and_case() {
        let m = ParsedMnemonic::parse(
            "  ABANDON  abandon\tabandon abandon abandon abandon\nabandon abandon abandon abandon abandon ABOUT ",
        )
        .unwrap();
        assert_eq!(m.word_count(), 12);
        assert_eq!(m.entropy_hex().expose(), "00000000000000000000000000000000");
        assert_eq!(format!("{m:?}"), "ParsedMnemonic([REDACTED; 12 words])");
    }

    #[test]
    fn parse_rejects_bad_count_unknown_word_and_bad_checksum() {
        assert!(ParsedMnemonic::parse("").is_err());
        assert!(ParsedMnemonic::parse("abandon abandon abandon").is_err());

        let unknown = ParsedMnemonic::parse(
            "abandon abandon notaword abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap_err();
        assert!(unknown.to_string().contains("word #3"));
        assert!(!unknown.to_string().contains("notaword"));

        let bad_cs = ParsedMnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
        )
        .unwrap_err();
        assert!(bad_cs.to_string().to_lowercase().contains("checksum"));
    }

    #[test]
    fn generate_round_trips_through_parse() {
        for wc in WordCount::ALL {
            let (m, warnings) = ParsedMnemonic::generate(wc, None).unwrap();
            assert!(warnings.is_empty());
            assert_eq!(m.word_count(), wc.words());
            let parsed = ParsedMnemonic::parse(m.phrase().expose()).unwrap();
            assert_eq!(parsed.entropy_hex(), m.entropy_hex());
        }
    }
}
