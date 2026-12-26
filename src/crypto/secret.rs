use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroize-on-drop wrapper for sensitive strings (mnemonics, passphrases, private key hex/WIF).
///
/// `Debug` always prints `"[REDACTED]"` to prevent accidental leaks in logs or backtraces.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns a masked placeholder preserving only word count (e.g. `"•••• •••• ••••"`).
    pub fn masked_words(&self) -> String {
        let count = self.0.split_whitespace().count();
        if count == 0 {
            return String::from("••••");
        }
        std::iter::repeat_n("••••", count)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Fixed-width masked placeholder for non-word secrets (keys, seeds, passphrases).
    pub fn masked_placeholder() -> &'static str {
        "••••••••••••••••"
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SecretString {}

/// Zeroize-on-drop wrapper for fixed-size secret byte arrays (private keys, seeds, chain codes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {N} bytes]")
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

/// Zeroize-on-drop wrapper for variable-length secret byte buffers (entropy).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_all_secret_types() {
        let s = SecretString::from("abandon abandon about");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert_eq!(s.masked_words(), "•••• •••• ••••");

        let b = SecretBytes::new([0xab; 32]);
        assert_eq!(format!("{b:?}"), "[REDACTED; 32 bytes]");

        let v = SecretVec::new(vec![1, 2, 3, 4]);
        assert_eq!(format!("{v:?}"), "[REDACTED; 4 bytes]");
    }
}
