use ed25519_dalek::SigningKey;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::crypto::path::{ChildNumber, DerivationPath};
use crate::crypto::secret::{SecretBytes, SecretString};
use crate::error::{Result, WalletError};

type HmacSha512 = Hmac<Sha512>;

const ED25519_SEED_KEY: &[u8] = b"ed25519 seed";

/// Extended private key for Ed25519 SLIP-0010 hierarchical deterministic derivation.
///
/// Ed25519 in SLIP-0010 supports **hardened derivation only**.
pub struct Ed25519ExtendedKey {
    chain_code: SecretBytes<32>,
    private_key: SecretBytes<32>,
}

impl std::fmt::Debug for Ed25519ExtendedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519ExtendedKey")
            .field("chain_code", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl Ed25519ExtendedKey {
    /// Derives the SLIP-0010 Ed25519 master key from seed bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let mut mac = HmacSha512::new_from_slice(ED25519_SEED_KEY)
            .map_err(|e| WalletError::Derivation(format!("HMAC init failed: {e}")))?;
        mac.update(seed);
        let result = Zeroizing::new(mac.finalize().into_bytes());

        let mut il = [0u8; 32];
        let mut ir = [0u8; 32];
        il.copy_from_slice(&result[..32]);
        ir.copy_from_slice(&result[32..]);

        Ok(Self {
            chain_code: SecretBytes::new(ir),
            private_key: SecretBytes::new(il),
        })
    }

    /// Derives a hardened child key; rejects unhardened indices per SLIP-0010.
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self> {
        if !child.is_hardened() {
            return Err(WalletError::UnhardenedEd25519Path(child.to_string()));
        }

        let mut data = Zeroizing::new(Vec::with_capacity(37));
        data.push(0x00);
        data.extend_from_slice(self.private_key.as_slice());
        data.extend_from_slice(&child.to_u32().to_be_bytes());

        let mut mac = HmacSha512::new_from_slice(self.chain_code.as_slice())
            .map_err(|e| WalletError::Derivation(format!("HMAC init failed: {e}")))?;
        mac.update(data.as_slice());
        let result = Zeroizing::new(mac.finalize().into_bytes());

        let mut il = [0u8; 32];
        let mut ir = [0u8; 32];
        il.copy_from_slice(&result[..32]);
        ir.copy_from_slice(&result[32..]);

        Ok(Self {
            chain_code: SecretBytes::new(ir),
            private_key: SecretBytes::new(il),
        })
    }

    /// Derives along a full hardened-only path.
    pub fn derive_path(&self, path: &DerivationPath) -> Result<Self> {
        path.ensure_all_hardened()?;
        let mut current = Self {
            chain_code: self.chain_code.clone(),
            private_key: self.private_key.clone(),
        };
        for seg in path.segments() {
            current = current.derive_child(*seg)?;
        }
        Ok(current)
    }

    pub fn private_key_bytes(&self) -> SecretBytes<32> {
        self.private_key.clone()
    }

    /// Returns the 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let signing = SigningKey::from_bytes(self.private_key.expose());
        signing.verifying_key().to_bytes()
    }

    /// Returns the 64-byte Solana wallet keypair (`secret32 || pub32`) encoded in Base58.
    pub fn solana_keypair_base58(&self) -> SecretString {
        let pub_bytes = self.public_key_bytes();
        let mut kp = Zeroizing::new([0u8; 64]);
        kp[..32].copy_from_slice(self.private_key.as_slice());
        kp[32..].copy_from_slice(&pub_bytes);
        SecretString::new(bs58::encode(kp.as_slice()).into_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn slip10_ed25519_vector_1() {
        // Official SLIP-0010 Ed25519 test vector 1: seed = 000102030405060708090a0b0c0d0e0f
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = Ed25519ExtendedKey::from_seed(&seed).unwrap();
        assert_eq!(
            hex::encode(master.private_key_bytes().expose()),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex::encode(master.chain_code.expose()),
            "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"
        );

        let m_0h = master
            .derive_path(&DerivationPath::from_str("m/0'").unwrap())
            .unwrap();
        assert_eq!(
            hex::encode(m_0h.private_key_bytes().expose()),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );
        assert_eq!(
            hex::encode(m_0h.chain_code.expose()),
            "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69"
        );
    }

    #[test]
    fn slip10_rejects_unhardened_path() {
        let seed = [0x42u8; 64];
        let master = Ed25519ExtendedKey::from_seed(&seed).unwrap();
        let bad = DerivationPath::from_str("m/44'/501'/0'/0").unwrap();
        assert!(master.derive_path(&bad).is_err());
    }
}
