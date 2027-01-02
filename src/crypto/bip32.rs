use std::str::FromStr;

use hmac::{Hmac, KeyInit, Mac};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::{Group, PrimeField};
use k256::{AffinePoint, ProjectivePoint, PublicKey, Scalar, SecretKey};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::crypto::address::{base58check_decode, base58check_encode, hash160};
use crate::crypto::path::{ChildNumber, DerivationPath};
use crate::crypto::secret::{SecretBytes, SecretString};
use crate::error::{Result, WalletError};

type HmacSha512 = Hmac<Sha512>;

const BITCOIN_SEED_KEY: &[u8] = b"Bitcoin seed";
const XPRV_VERSION: [u8; 4] = [0x04, 0x88, 0xad, 0xe4];
const XPUB_VERSION: [u8; 4] = [0x04, 0x88, 0xb2, 0x1e];
pub const YPRV_VERSION: [u8; 4] = [0x04, 0x9d, 0x78, 0x78];
pub const YPUB_VERSION: [u8; 4] = [0x04, 0x9d, 0x7c, 0xb2];
pub const ZPRV_VERSION: [u8; 4] = [0x04, 0xb2, 0x43, 0x0c];
pub const ZPUB_VERSION: [u8; 4] = [0x04, 0xb2, 0x47, 0x46];

/// Extended private key for secp256k1 BIP32 hierarchical deterministic derivation.
pub struct ExtendedPrivateKey {
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: SecretBytes<32>,
    private_key: SecretBytes<32>,
}

impl std::fmt::Debug for ExtendedPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtendedPrivateKey")
            .field("depth", &self.depth)
            .field("parent_fingerprint", &hex::encode(self.parent_fingerprint))
            .field("child_number", &self.child_number)
            .field("chain_code", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl ExtendedPrivateKey {
    /// Derives the BIP32 master extended private key from a 16..=64-byte (128..=512-bit) seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if !(16..=64).contains(&seed.len()) {
            return Err(WalletError::Derivation(format!(
                "BIP32 seed length must be between 16 and 64 bytes (got {})",
                seed.len()
            )));
        }
        let mut mac = HmacSha512::new_from_slice(BITCOIN_SEED_KEY)
            .map_err(|e| WalletError::Derivation(format!("HMAC init failed: {e}")))?;
        mac.update(seed);
        let result = Zeroizing::new(mac.finalize().into_bytes());

        let mut il = [0u8; 32];
        let mut ir = [0u8; 32];
        il.copy_from_slice(&result[..32]);
        ir.copy_from_slice(&result[32..]);

        // Reject invalid master key per BIP32 (il == 0 or il >= n).
        let _ = SecretKey::from_slice(&il).map_err(|_| {
            WalletError::Derivation("derived BIP32 master key is outside curve order".to_owned())
        })?;

        Ok(Self {
            depth: 0,
            parent_fingerprint: [0u8; 4],
            child_number: 0,
            chain_code: SecretBytes::new(ir),
            private_key: SecretBytes::new(il),
        })
    }

    /// Derives a single direct child extended private key.
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self> {
        let mut data = Zeroizing::new(Vec::with_capacity(37));
        match child {
            ChildNumber::Hardened(_) => {
                data.push(0x00);
                data.extend_from_slice(self.private_key.as_slice());
            }
            ChildNumber::Normal(_) => {
                let pub_compressed = self.public_key_compressed()?;
                data.extend_from_slice(&pub_compressed);
            }
        }
        data.extend_from_slice(&child.to_u32().to_be_bytes());

        let mut mac = HmacSha512::new_from_slice(self.chain_code.as_slice())
            .map_err(|e| WalletError::Derivation(format!("HMAC init failed: {e}")))?;
        mac.update(data.as_slice());
        let result = Zeroizing::new(mac.finalize().into_bytes());

        let mut il_bytes = Zeroizing::new([0u8; 32]);
        let mut ir_bytes = [0u8; 32];
        il_bytes.copy_from_slice(&result[..32]);
        ir_bytes.copy_from_slice(&result[32..]);

        let il_scalar: Option<Scalar> = Scalar::from_repr((*il_bytes).into()).into();
        let il_scalar = il_scalar.ok_or_else(|| {
            WalletError::Derivation("invalid BIP32 child tweak (>= curve order)".to_owned())
        })?;
        if bool::from(il_scalar.is_zero()) {
            return Err(WalletError::Derivation(
                "invalid BIP32 child tweak (zero)".to_owned(),
            ));
        }

        let parent_scalar: Option<Scalar> =
            Scalar::from_repr((*self.private_key.expose()).into()).into();
        let parent_scalar = parent_scalar
            .ok_or_else(|| WalletError::Derivation("invalid parent scalar".to_owned()))?;
        let child_scalar = parent_scalar + il_scalar;
        if bool::from(child_scalar.is_zero()) {
            return Err(WalletError::Derivation(
                "invalid BIP32 child key (zero)".to_owned(),
            ));
        }

        let mut child_key = [0u8; 32];
        child_key.copy_from_slice(&child_scalar.to_repr());

        let next_depth = self
            .depth
            .checked_add(1)
            .ok_or_else(|| WalletError::Derivation("BIP32 depth overflow (> 255)".to_owned()))?;

        let parent_fp = self.fingerprint()?;

        Ok(Self {
            depth: next_depth,
            parent_fingerprint: parent_fp,
            child_number: child.to_u32(),
            chain_code: SecretBytes::new(ir_bytes),
            private_key: SecretBytes::new(child_key),
        })
    }

    /// Derives along a full BIP32 path from this extended private key.
    pub fn derive_path(&self, path: &DerivationPath) -> Result<Self> {
        let mut current = Self {
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
            chain_code: self.chain_code.clone(),
            private_key: self.private_key.clone(),
        };
        for seg in path.segments() {
            current = current.derive_child(*seg)?;
        }
        Ok(current)
    }

    /// Raw 32-byte private key (zeroize-on-drop wrapper).
    pub fn private_key_bytes(&self) -> SecretBytes<32> {
        self.private_key.clone()
    }

    /// Returns the secp256k1 affine public key point.
    pub fn public_point(&self) -> Result<AffinePoint> {
        let sk = SecretKey::from_slice(self.private_key.as_slice())
            .map_err(|e| WalletError::Derivation(format!("invalid secp256k1 key: {e}")))?;
        let point = ProjectivePoint::from(sk.public_key().as_affine());
        Ok(point.to_affine())
    }

    /// Returns the 33-byte SEC1 compressed public key.
    pub fn public_key_compressed(&self) -> Result<[u8; 33]> {
        let point = self.public_point()?;
        let encoded = point.to_sec1_point(true);
        let bytes = encoded.as_bytes();
        let mut out = [0u8; 33];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// Returns the 65-byte SEC1 uncompressed public key (`0x04 || X || Y`).
    pub fn public_key_uncompressed(&self) -> Result<[u8; 65]> {
        let point = self.public_point()?;
        let encoded = point.to_sec1_point(false);
        let bytes = encoded.as_bytes();
        let mut out = [0u8; 65];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// Returns the 4-byte BIP32 key fingerprint (first 4 bytes of HASH160(compressed pubkey)).
    pub fn fingerprint(&self) -> Result<[u8; 4]> {
        let pub_c = self.public_key_compressed()?;
        let h = hash160(&pub_c);
        let mut fp = [0u8; 4];
        fp.copy_from_slice(&h[..4]);
        Ok(fp)
    }

    /// Returns the 4-byte BIP32 key fingerprint as lowercase 8-char hex.
    pub fn fingerprint_hex(&self) -> Result<String> {
        Ok(hex::encode(self.fingerprint()?))
    }

    /// Serializes as Base58Check mainnet extended public key (`xpub...`).
    pub fn to_xpub(&self) -> Result<String> {
        self.to_xpub_with_version(XPUB_VERSION)
    }

    /// Serializes as Base58Check extended public key with explicit 4-byte version prefix (e.g. SLIP-0132 `ypub`/`zpub`).
    pub fn to_xpub_with_version(&self, version: [u8; 4]) -> Result<String> {
        let mut payload = Vec::with_capacity(74);
        payload.push(self.depth);
        payload.extend_from_slice(&self.parent_fingerprint);
        payload.extend_from_slice(&self.child_number.to_be_bytes());
        payload.extend_from_slice(self.chain_code.as_slice());
        payload.extend_from_slice(&self.public_key_compressed()?);
        Ok(base58check_encode(&version, &payload))
    }

    /// Serializes as Base58Check mainnet extended private key (`xprv...`).
    pub fn to_xprv(&self) -> SecretString {
        self.to_xprv_with_version(XPRV_VERSION)
    }

    /// Serializes as Base58Check extended private key with explicit 4-byte version prefix (e.g. SLIP-0132 `yprv`/`zprv`).
    pub fn to_xprv_with_version(&self, version: [u8; 4]) -> SecretString {
        let mut payload = Zeroizing::new(Vec::with_capacity(74));
        payload.push(self.depth);
        payload.extend_from_slice(&self.parent_fingerprint);
        payload.extend_from_slice(&self.child_number.to_be_bytes());
        payload.extend_from_slice(self.chain_code.as_slice());
        payload.push(0x00);
        payload.extend_from_slice(self.private_key.as_slice());
        SecretString::new(base58check_encode(&version, payload.as_slice()))
    }

    /// Neuters this extended private key into its corresponding public key (`ExtendedPublicKey`).
    pub fn neuter(&self) -> Result<ExtendedPublicKey> {
        Ok(ExtendedPublicKey {
            version: XPUB_VERSION,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
            chain_code: *self.chain_code.expose(),
            public_key: self.public_key_compressed()?,
        })
    }
}

/// Extended public key for secp256k1 BIP32 watch-only (`CKDpub`) non-hardened derivation.
///
/// Holds **no** private key material. Supports mainnet `xpub`, `ypub`, and `zpub` prefixes.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtendedPublicKey {
    version: [u8; 4],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    public_key: [u8; 33],
}

impl std::fmt::Debug for ExtendedPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtendedPublicKey")
            .field("version", &hex::encode(self.version))
            .field("depth", &self.depth)
            .field("parent_fingerprint", &hex::encode(self.parent_fingerprint))
            .field("child_number", &self.child_number)
            .field("public_key", &hex::encode(self.public_key))
            .finish()
    }
}

impl ExtendedPublicKey {
    pub fn version(&self) -> [u8; 4] {
        self.version
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    pub fn public_key_compressed(&self) -> [u8; 33] {
        self.public_key
    }

    pub fn public_point(&self) -> Result<AffinePoint> {
        let pk = PublicKey::from_sec1_bytes(&self.public_key).map_err(|e| {
            WalletError::Derivation(format!("invalid compressed secp256k1 public key: {e}"))
        })?;
        Ok(*pk.as_affine())
    }

    pub fn public_key_uncompressed(&self) -> Result<[u8; 65]> {
        let point = self.public_point()?;
        let encoded = point.to_sec1_point(false);
        let bytes = encoded.as_bytes();
        let mut out = [0u8; 65];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    pub fn fingerprint(&self) -> [u8; 4] {
        let h = hash160(&self.public_key);
        let mut fp = [0u8; 4];
        fp.copy_from_slice(&h[..4]);
        fp
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint())
    }

    /// Derives a non-hardened direct child extended public key per BIP32 `CKDpub`.
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self> {
        if child.is_hardened() {
            return Err(WalletError::Derivation(format!(
                "cannot derive hardened child '{child}' from an extended public key"
            )));
        }

        let mut data = Vec::with_capacity(37);
        data.extend_from_slice(&self.public_key);
        data.extend_from_slice(&child.to_u32().to_be_bytes());

        let mut mac = HmacSha512::new_from_slice(&self.chain_code)
            .map_err(|e| WalletError::Derivation(format!("HMAC init failed: {e}")))?;
        mac.update(&data);
        let result = mac.finalize().into_bytes();

        let mut il_bytes = [0u8; 32];
        let mut ir_bytes = [0u8; 32];
        il_bytes.copy_from_slice(&result[..32]);
        ir_bytes.copy_from_slice(&result[32..]);

        let il_scalar: Option<Scalar> = Scalar::from_repr(il_bytes.into()).into();
        let il_scalar = il_scalar.ok_or_else(|| {
            WalletError::Derivation("invalid BIP32 child tweak (>= curve order)".to_owned())
        })?;
        if bool::from(il_scalar.is_zero()) {
            return Err(WalletError::Derivation(
                "invalid BIP32 child tweak (zero)".to_owned(),
            ));
        }

        let parent_point = ProjectivePoint::from(self.public_point()?);
        let child_point = parent_point + (ProjectivePoint::GENERATOR * il_scalar);
        if bool::from(child_point.is_identity()) {
            return Err(WalletError::Derivation(
                "invalid BIP32 child public key (point at infinity)".to_owned(),
            ));
        }

        let encoded = child_point.to_affine().to_sec1_point(true);
        let mut child_pub = [0u8; 33];
        child_pub.copy_from_slice(encoded.as_bytes());

        let next_depth = self
            .depth
            .checked_add(1)
            .ok_or_else(|| WalletError::Derivation("BIP32 depth overflow (> 255)".to_owned()))?;

        Ok(Self {
            version: self.version,
            depth: next_depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child.to_u32(),
            chain_code: ir_bytes,
            public_key: child_pub,
        })
    }

    /// Derives along a relative non-hardened path from this extended public key.
    pub fn derive_path(&self, path: &DerivationPath) -> Result<Self> {
        let mut current = self.clone();
        for seg in path.segments() {
            current = current.derive_child(*seg)?;
        }
        Ok(current)
    }

    pub fn to_xpub(&self) -> String {
        self.to_xpub_with_version(XPUB_VERSION)
    }

    pub fn to_xpub_with_version(&self, version: [u8; 4]) -> String {
        let mut payload = Vec::with_capacity(74);
        payload.push(self.depth);
        payload.extend_from_slice(&self.parent_fingerprint);
        payload.extend_from_slice(&self.child_number.to_be_bytes());
        payload.extend_from_slice(&self.chain_code);
        payload.extend_from_slice(&self.public_key);
        base58check_encode(&version, &payload)
    }
}

impl FromStr for ExtendedPublicKey {
    type Err = WalletError;

    fn from_str(s: &str) -> Result<Self> {
        let raw = base58check_decode(s)?;
        if raw.len() != 78 {
            return Err(WalletError::Derivation(format!(
                "invalid extended public key length {} (expected 78 bytes)",
                raw.len()
            )));
        }

        let mut version = [0u8; 4];
        version.copy_from_slice(&raw[0..4]);
        if version != XPUB_VERSION && version != YPUB_VERSION && version != ZPUB_VERSION {
            return Err(WalletError::Derivation(format!(
                "unsupported extended public key version 0x{} (expected xpub, ypub, or zpub)",
                hex::encode(version)
            )));
        }

        let depth = raw[4];
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&raw[5..9]);
        let mut child_bytes = [0u8; 4];
        child_bytes.copy_from_slice(&raw[9..13]);
        let child_number = u32::from_be_bytes(child_bytes);

        if depth == 0 && parent_fingerprint != [0u8; 4] {
            return Err(WalletError::Derivation(
                "invalid extended public key: zero depth with non-zero parent fingerprint"
                    .to_owned(),
            ));
        }
        if depth == 0 && child_number != 0 {
            return Err(WalletError::Derivation(
                "invalid extended public key: zero depth with non-zero child number".to_owned(),
            ));
        }

        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&raw[13..45]);
        let mut public_key = [0u8; 33];
        public_key.copy_from_slice(&raw[45..78]);

        if public_key[0] != 0x02 && public_key[0] != 0x03 {
            return Err(WalletError::Derivation(format!(
                "invalid public key prefix 0x{:02x} (expected 0x02 or 0x03)",
                public_key[0]
            )));
        }

        // Validate point lies on secp256k1.
        let _ = PublicKey::from_sec1_bytes(&public_key).map_err(|e| {
            WalletError::Derivation(format!("invalid secp256k1 public key point: {e}"))
        })?;

        Ok(Self {
            version,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            public_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn bip32_vector_1() {
        // Official BIP32 test vector 1: seed = 000102030405060708090a0b0c0d0e0f
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedPrivateKey::from_seed(&seed).unwrap();
        assert_eq!(
            master.to_xpub().unwrap(),
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
        );
        assert_eq!(
            master.to_xprv().expose(),
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        );

        let m_0h = master
            .derive_path(&DerivationPath::from_str("m/0'").unwrap())
            .unwrap();
        assert_eq!(
            m_0h.to_xpub().unwrap(),
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
        );
        assert_eq!(
            m_0h.to_xprv().expose(),
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"
        );

        let m_0h_1 = master
            .derive_path(&DerivationPath::from_str("m/0'/1").unwrap())
            .unwrap();
        assert_eq!(
            m_0h_1.to_xpub().unwrap(),
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
        );
        assert_eq!(
            m_0h_1.to_xprv().expose(),
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"
        );

        let m_deep = master
            .derive_path(&DerivationPath::from_str("m/0'/1/2'/2/1000000000").unwrap())
            .unwrap();
        assert_eq!(
            m_deep.to_xpub().unwrap(),
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
        );
        assert_eq!(
            m_deep.to_xprv().expose(),
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76"
        );
    }

    #[test]
    fn bip32_vector_2_3_4_leading_zeros() {
        // Vector 2
        let s2 = hex::decode(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        )
        .unwrap();
        let d2 = ExtendedPrivateKey::from_seed(&s2)
            .unwrap()
            .derive_path(&DerivationPath::from_str("m/0/2147483647'/1/2147483646'/2").unwrap())
            .unwrap();
        assert_eq!(
            d2.to_xpub().unwrap(),
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"
        );
        assert_eq!(
            d2.to_xprv().expose(),
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j"
        );

        // Vector 3 (leading zeros)
        let s3 = hex::decode(
            "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
        )
        .unwrap();
        let d3 = ExtendedPrivateKey::from_seed(&s3)
            .unwrap()
            .derive_path(&DerivationPath::from_str("m/0'").unwrap())
            .unwrap();
        assert_eq!(
            d3.to_xpub().unwrap(),
            "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y"
        );
        assert_eq!(
            d3.to_xprv().expose(),
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"
        );

        // Vector 4 (leading zeros)
        let s4 = hex::decode("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678")
            .unwrap();
        let d4 = ExtendedPrivateKey::from_seed(&s4)
            .unwrap()
            .derive_path(&DerivationPath::from_str("m/0'/1'").unwrap())
            .unwrap();
        assert_eq!(
            d4.to_xpub().unwrap(),
            "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt"
        );
        assert_eq!(
            d4.to_xprv().expose(),
            "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1"
        );
    }

    #[test]
    fn bip32_seed_length_bounds() {
        assert!(ExtendedPrivateKey::from_seed(&[0u8; 15]).is_err());
        assert!(ExtendedPrivateKey::from_seed(&[0u8; 65]).is_err());
        assert!(ExtendedPrivateKey::from_seed(&[0x42u8; 16]).is_ok());
        assert!(ExtendedPrivateKey::from_seed(&[0x42u8; 64]).is_ok());
    }

    #[test]
    fn ckdpub_matches_neutered_ckdpriv_and_rejects_hardened() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedPrivateKey::from_seed(&seed).unwrap();
        let parent_prv = master
            .derive_path(&DerivationPath::from_str("m/0'").unwrap())
            .unwrap();
        let parent_pub = ExtendedPublicKey::from_str(&parent_prv.to_xpub().unwrap()).unwrap();

        let child_prv = parent_prv
            .derive_child(ChildNumber::normal(1).unwrap())
            .unwrap();
        let child_pub = parent_pub
            .derive_child(ChildNumber::normal(1).unwrap())
            .unwrap();
        assert_eq!(child_pub.to_xpub(), child_prv.to_xpub().unwrap());
        assert_eq!(
            child_pub.public_key_compressed(),
            child_prv.public_key_compressed().unwrap()
        );
        assert_eq!(child_pub, child_prv.neuter().unwrap());

        // Hardened derivation from xpub MUST fail.
        assert!(
            parent_pub
                .derive_child(ChildNumber::hardened(0).unwrap())
                .is_err()
        );
    }

    #[test]
    fn bip32_vector_5_invalid_xpubs() {
        // Official BIP32 test vector 5 invalid extended public keys.
        let invalid = [
            // pubkey version / prvkey mismatch
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
            // invalid pubkey prefix 04
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
            // invalid pubkey prefix 01
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
            // zero depth with non-zero parent fingerprint
            "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
            // zero depth with non-zero index
            "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
            // unknown extended key version
            "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
            // invalid pubkey point (not on curve)
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
            // invalid checksum
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
            // valid xprv must not parse as xpub
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        ];
        for bad in invalid {
            assert!(
                ExtendedPublicKey::from_str(bad).is_err(),
                "expected ExtendedPublicKey::from_str to reject invalid vector: {bad}"
            );
        }
    }
}
