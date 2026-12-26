use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{Result, WalletError};

/// BIP32 hardened index offset (`2^31`).
pub const HARDENED_OFFSET: u32 = 0x8000_0000;

/// Safety cap for a single batch address derivation request.
pub const MAX_BATCH_SIZE: u32 = 1000;

/// A single BIP32/SLIP-0010 derivation path segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChildNumber {
    Normal(u32),
    Hardened(u32),
}

impl ChildNumber {
    pub fn normal(index: u32) -> Result<Self> {
        if index >= HARDENED_OFFSET {
            return Err(WalletError::InvalidPath(format!(
                "index {index} exceeds maximum {}",
                HARDENED_OFFSET - 1
            )));
        }
        Ok(Self::Normal(index))
    }

    pub fn hardened(index: u32) -> Result<Self> {
        if index >= HARDENED_OFFSET {
            return Err(WalletError::InvalidPath(format!(
                "hardened index {index} exceeds maximum {}",
                HARDENED_OFFSET - 1
            )));
        }
        Ok(Self::Hardened(index))
    }

    pub fn is_hardened(self) -> bool {
        matches!(self, Self::Hardened(_))
    }

    pub fn index(self) -> u32 {
        match self {
            Self::Normal(i) | Self::Hardened(i) => i,
        }
    }

    /// Returns the 32-bit serialized index including the hardened flag bit if hardened.
    pub fn to_u32(self) -> u32 {
        match self {
            Self::Normal(i) => i,
            Self::Hardened(i) => i | HARDENED_OFFSET,
        }
    }
}

impl fmt::Display for ChildNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Normal(i) => write!(f, "{i}"),
            Self::Hardened(i) => write!(f, "{i}'"),
        }
    }
}

/// Parsed BIP32/SLIP-0010 derivation path (e.g. `m/84'/0'/0'/0/0`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DerivationPath {
    segments: Vec<ChildNumber>,
}

impl DerivationPath {
    pub fn master() -> Self {
        Self {
            segments: Vec::new(),
        }
    }

    pub fn from_segments(segments: Vec<ChildNumber>) -> Self {
        Self { segments }
    }

    pub fn segments(&self) -> &[ChildNumber] {
        &self.segments
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn is_all_hardened(&self) -> bool {
        self.segments.iter().all(|s| s.is_hardened())
    }

    pub fn ensure_all_hardened(&self) -> Result<()> {
        if !self.is_all_hardened() {
            return Err(WalletError::UnhardenedEd25519Path(self.to_string()));
        }
        Ok(())
    }

    pub fn child(&self, segment: ChildNumber) -> Self {
        let mut segments = self.segments.clone();
        segments.push(segment);
        Self { segments }
    }

    pub fn parent(&self) -> Option<Self> {
        if self.segments.is_empty() {
            None
        } else {
            let mut segments = self.segments.clone();
            segments.pop();
            Some(Self { segments })
        }
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("m")?;
        for seg in &self.segments {
            write!(f, "/{seg}")?;
        }
        Ok(())
    }
}

impl FromStr for DerivationPath {
    type Err = WalletError;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(WalletError::InvalidPath("path is empty".to_owned()));
        }
        if trimmed == "m" || trimmed == "M" {
            return Ok(Self::master());
        }
        let rest = trimmed
            .strip_prefix("m/")
            .or_else(|| trimmed.strip_prefix("M/"))
            .ok_or_else(|| {
                WalletError::InvalidPath(format!("path '{trimmed}' must start with 'm/'"))
            })?;
        if rest.is_empty() {
            return Err(WalletError::InvalidPath(
                "path has a trailing '/'".to_owned(),
            ));
        }

        let mut segments = Vec::new();
        for part in rest.split('/') {
            if part.is_empty() {
                return Err(WalletError::InvalidPath(format!(
                    "empty segment in path '{trimmed}'"
                )));
            }
            let (digits, hardened) = if let Some(d) = part
                .strip_suffix('\'')
                .or_else(|| part.strip_suffix('h'))
                .or_else(|| part.strip_suffix('H'))
            {
                (d, true)
            } else {
                (part, false)
            };
            if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
                return Err(WalletError::InvalidPath(format!(
                    "invalid segment '{part}' in path '{trimmed}'"
                )));
            }
            let value = digits.parse::<u32>().map_err(|_| {
                WalletError::InvalidPath(format!("index overflow in segment '{part}'"))
            })?;
            let child = if hardened {
                ChildNumber::hardened(value)?
            } else {
                ChildNumber::normal(value)?
            };
            segments.push(child);
        }

        Ok(Self { segments })
    }
}

/// Validates a batch index range `start..=end` against order, BIP32 bounds, and safety cap.
pub fn validate_batch_range(start: u32, end: u32) -> Result<()> {
    if start > end {
        return Err(WalletError::InvalidBatchRange {
            start,
            end,
            reason: "start index is greater than end index".to_owned(),
        });
    }
    if end >= HARDENED_OFFSET {
        return Err(WalletError::InvalidBatchRange {
            start,
            end,
            reason: format!("end index exceeds maximum {}", HARDENED_OFFSET - 1),
        });
    }
    let count = end - start + 1;
    if count > MAX_BATCH_SIZE {
        return Err(WalletError::InvalidBatchRange {
            start,
            end,
            reason: format!("batch size {count} exceeds maximum {MAX_BATCH_SIZE}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_paths() {
        assert_eq!(DerivationPath::from_str("m").unwrap().to_string(), "m");
        assert_eq!(
            DerivationPath::from_str("m/84'/0'/0'/0/5")
                .unwrap()
                .to_string(),
            "m/84'/0'/0'/0/5"
        );
        assert_eq!(
            DerivationPath::from_str("m/44h/501H/0'/0'")
                .unwrap()
                .to_string(),
            "m/44'/501'/0'/0'"
        );
        let sol = DerivationPath::from_str("m/44'/501'/0'/0'").unwrap();
        assert!(sol.is_all_hardened());
        assert!(sol.ensure_all_hardened().is_ok());

        let btc = DerivationPath::from_str("m/84'/0'/0'/0/0").unwrap();
        assert!(!btc.is_all_hardened());
        assert!(btc.ensure_all_hardened().is_err());
    }

    #[test]
    fn parse_rejects_invalid_paths() {
        for bad in [
            "",
            "84'/0'/0'",
            "m/",
            "m/84'//0'",
            "m/84'/0'/",
            "m/-1/0",
            "m/abc",
            "m/2147483648",
            "m/2147483648'",
            "m/'",
        ] {
            assert!(
                DerivationPath::from_str(bad).is_err(),
                "expected error for '{bad}'"
            );
        }
    }

    #[test]
    fn batch_range_validation() {
        assert!(validate_batch_range(0, 0).is_ok());
        assert!(validate_batch_range(0, 9).is_ok());
        assert!(validate_batch_range(5, 3).is_err());
        assert!(validate_batch_range(0, MAX_BATCH_SIZE).is_err());
        assert!(validate_batch_range(0, HARDENED_OFFSET).is_err());
    }
}
