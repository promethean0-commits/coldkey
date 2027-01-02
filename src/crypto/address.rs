use bech32::{Hrp, segwit};
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::{Group, PrimeField};
use k256::{AffinePoint, ProjectivePoint, Scalar};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use zeroize::Zeroizing;

use crate::crypto::secret::SecretString;
use crate::error::{Result, WalletError};

/// Computes `SHA-256(SHA-256(data))`.
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// Computes `RIPEMD-160(SHA-256(data))`.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripe = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripe);
    out
}

/// Encodes `version || payload` with Base58Check (4-byte double-SHA256 checksum).
pub fn base58check_encode(version: &[u8], payload: &[u8]) -> String {
    let mut buf = Zeroizing::new(Vec::with_capacity(version.len() + payload.len() + 4));
    buf.extend_from_slice(version);
    buf.extend_from_slice(payload);
    let checksum = double_sha256(buf.as_slice());
    buf.extend_from_slice(&checksum[..4]);
    bs58::encode(buf.as_slice()).into_string()
}

/// Decodes a Base58Check string, verifying its 4-byte double-SHA256 checksum.
pub fn base58check_decode(input: &str) -> Result<Vec<u8>> {
    let decoded = Zeroizing::new(
        bs58::decode(input.trim())
            .into_vec()
            .map_err(|e| WalletError::Encoding(format!("invalid Base58 string: {e}")))?,
    );
    if decoded.len() < 4 {
        return Err(WalletError::Encoding(
            "Base58Check payload is too short (missing checksum)".to_owned(),
        ));
    }
    let split = decoded.len() - 4;
    let payload = &decoded[..split];
    let checksum = &decoded[split..];
    let expected = double_sha256(payload);
    if checksum != &expected[..4] {
        return Err(WalletError::Encoding(
            "invalid Base58Check checksum".to_owned(),
        ));
    }
    Ok(payload.to_vec())
}

/// Computes a BIP340/BIP341 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Encodes a compressed secp256k1 private key as WIF (Wallet Import Format).
pub fn encode_wif_compressed(version_byte: u8, privkey: &[u8; 32]) -> SecretString {
    let mut payload = Zeroizing::new([0u8; 33]);
    payload[..32].copy_from_slice(privkey);
    payload[32] = 0x01; // compressed pubkey flag
    SecretString::new(base58check_encode(&[version_byte], payload.as_slice()))
}

/// Bitcoin Legacy P2PKH address (`1...`, BIP44).
pub fn btc_p2pkh(compressed_pub: &[u8; 33]) -> String {
    base58check_encode(&[0x00], &hash160(compressed_pub))
}

/// Bitcoin Nested SegWit P2SH-P2WPKH address (`3...`, BIP49).
pub fn btc_p2sh_p2wpkh(compressed_pub: &[u8; 33]) -> String {
    let pub_hash = hash160(compressed_pub);
    let mut redeem_script = [0u8; 22];
    redeem_script[0] = 0x00; // OP_0
    redeem_script[1] = 0x14; // push 20 bytes
    redeem_script[2..].copy_from_slice(&pub_hash);
    base58check_encode(&[0x05], &hash160(&redeem_script))
}

/// Bitcoin Native SegWit P2WPKH address (`bc1q...`, BIP84, Bech32 v0).
pub fn btc_p2wpkh(compressed_pub: &[u8; 33]) -> Result<String> {
    let hrp =
        Hrp::parse("bc").map_err(|e| WalletError::Encoding(format!("invalid HRP 'bc': {e}")))?;
    let program = hash160(compressed_pub);
    segwit::encode_v0(hrp, &program)
        .map_err(|e| WalletError::Encoding(format!("bech32 v0 encoding failed: {e}")))
}

/// Bitcoin Taproot P2TR address (`bc1p...`, BIP86 key-path-only, Bech32m v1).
pub fn btc_p2tr(internal_point: &AffinePoint) -> Result<String> {
    // BIP341: lift_x requires even Y coordinate.
    let even_point = if bool::from(internal_point.y_is_odd()) {
        -*internal_point
    } else {
        *internal_point
    };

    let internal_sec1 = even_point.to_sec1_point(true);
    let x_only = &internal_sec1.as_bytes()[1..33];

    let tweak_bytes = tagged_hash("TapTweak", x_only);
    let tweak_scalar: Option<Scalar> = Scalar::from_repr(tweak_bytes.into()).into();
    let tweak_scalar = tweak_scalar.ok_or_else(|| {
        WalletError::Encoding("Taproot tweak hash exceeded secp256k1 curve order".to_owned())
    })?;

    let output_point =
        ProjectivePoint::from(even_point) + (ProjectivePoint::GENERATOR * tweak_scalar);
    if bool::from(output_point.is_identity()) {
        return Err(WalletError::Encoding(
            "Taproot tweaked output point is at infinity".to_owned(),
        ));
    }

    let output_affine = output_point.to_affine();
    let output_sec1 = output_affine.to_sec1_point(true);
    let output_x = &output_sec1.as_bytes()[1..33];

    let hrp =
        Hrp::parse("bc").map_err(|e| WalletError::Encoding(format!("invalid HRP 'bc': {e}")))?;
    segwit::encode_v1(hrp, output_x)
        .map_err(|e| WalletError::Encoding(format!("bech32m v1 encoding failed: {e}")))
}

/// Litecoin Legacy P2PKH address (`L...`, BIP44, version byte `0x30`).
pub fn ltc_p2pkh(compressed_pub: &[u8; 33]) -> String {
    base58check_encode(&[0x30], &hash160(compressed_pub))
}

/// Litecoin Native SegWit P2WPKH address (`ltc1q...`, BIP84, Bech32 v0).
pub fn ltc_p2wpkh(compressed_pub: &[u8; 33]) -> Result<String> {
    let hrp =
        Hrp::parse("ltc").map_err(|e| WalletError::Encoding(format!("invalid HRP 'ltc': {e}")))?;
    let program = hash160(compressed_pub);
    segwit::encode_v0(hrp, &program)
        .map_err(|e| WalletError::Encoding(format!("bech32 v0 encoding failed: {e}")))
}

/// Ethereum / EVM EIP-55 checksummed address (`0x...`) from a 65-byte uncompressed pubkey.
pub fn eth_eip55_from_uncompressed(uncompressed_pub: &[u8; 65]) -> String {
    let hash = Keccak256::digest(&uncompressed_pub[1..65]);
    eip55_checksum(&hash[12..32])
}

/// Applies EIP-55 mixed-case checksum to a 20-byte Ethereum address.
pub fn eip55_checksum(addr_bytes: &[u8]) -> String {
    let lower_hex = hex::encode(addr_bytes);
    let hash = Keccak256::digest(lower_hex.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower_hex.chars().enumerate() {
        if ch.is_ascii_hexdigit() && !ch.is_ascii_digit() {
            let nibble = if i % 2 == 0 {
                hash[i / 2] >> 4
            } else {
                hash[i / 2] & 0x0f
            };
            if nibble >= 8 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Solana Base58-encoded Ed25519 public key address.
pub fn sol_address(ed25519_pub: &[u8; 32]) -> String {
    bs58::encode(ed25519_pub).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_official_vectors() {
        let cases = [
            "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "fB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "dbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "D1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ];
        for expected in cases {
            let raw = hex::decode(expected).unwrap();
            assert_eq!(eip55_checksum(&raw), format!("0x{expected}"));
        }
    }
}
