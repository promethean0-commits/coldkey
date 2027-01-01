use std::str::FromStr;

use coldkey::crypto::coins::{CoinProfile, derive_custom_path, derive_profile_batch};
use coldkey::crypto::mnemonic::ParsedMnemonic;
use coldkey::crypto::path::DerivationPath;

const ABANDON_12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[test]
fn bip84_official_vectors() {
    let m = ParsedMnemonic::parse(ABANDON_12).unwrap();
    let seed = m.to_seed("");

    let recv = derive_profile_batch(seed.expose(), CoinProfile::BitcoinSegwit, 0, 0, 0, 1).unwrap();
    assert_eq!(recv.entries.len(), 2);
    assert_eq!(recv.master_fingerprint.as_deref(), Some("73c5da0a"));
    // Official BIP84 SLIP-0132 account zpub/zprv vectors
    assert_eq!(
        recv.slip132_xpub.as_deref(),
        Some(
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
        )
    );
    assert_eq!(
        recv.slip132_xprv.as_ref().unwrap().expose(),
        "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE"
    );
    let xpub84 = recv.account_xpub.as_deref().unwrap();
    assert_eq!(
        recv.output_descriptor.as_deref(),
        Some(format!("wpkh([73c5da0a/84h/0h/0h]{xpub84}/0/*)").as_str())
    );

    assert_eq!(recv.entries[0].path, "m/84'/0'/0'/0/0");
    assert_eq!(
        recv.entries[0].address,
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert_eq!(
        recv.entries[0].public_key,
        "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
    );
    assert_eq!(
        recv.entries[0].wif_or_keypair.as_ref().unwrap().expose(),
        "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"
    );

    assert_eq!(recv.entries[1].path, "m/84'/0'/0'/0/1");
    assert_eq!(
        recv.entries[1].address,
        "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
    );
    assert_eq!(
        recv.entries[1].wif_or_keypair.as_ref().unwrap().expose(),
        "Kxpf5b8p3qX56DKEe5NqWbNUP9MnqoRFzZwHRtsFqhzuvUJsYZCy"
    );

    let change =
        derive_profile_batch(seed.expose(), CoinProfile::BitcoinSegwit, 0, 1, 0, 0).unwrap();
    assert_eq!(
        change.entries[0].address,
        "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
    );
    assert_eq!(
        change.entries[0].wif_or_keypair.as_ref().unwrap().expose(),
        "KxuoxufJL5csa1Wieb2kp29VNdn92Us8CoaUG3aGtPtcF3AzeXvF"
    );
}

#[test]
fn bip86_official_taproot_vectors() {
    let m = ParsedMnemonic::parse(ABANDON_12).unwrap();
    let seed = m.to_seed("");

    let recv =
        derive_profile_batch(seed.expose(), CoinProfile::BitcoinTaproot, 0, 0, 0, 1).unwrap();
    assert_eq!(recv.master_fingerprint.as_deref(), Some("73c5da0a"));
    assert_eq!(
        recv.account_xpub.as_deref(),
        Some(
            "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"
        )
    );
    assert_eq!(
        recv.account_xprv.as_ref().unwrap().expose(),
        "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk"
    );
    assert_eq!(
        recv.output_descriptor.as_deref(),
        Some(
            "tr([73c5da0a/86h/0h/0h]xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)"
        )
    );

    assert_eq!(
        recv.entries[0].address,
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );
    assert_eq!(
        recv.entries[1].address,
        "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh"
    );

    let change =
        derive_profile_batch(seed.expose(), CoinProfile::BitcoinTaproot, 0, 1, 0, 0).unwrap();
    assert_eq!(
        change.entries[0].address,
        "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"
    );
}

#[test]
fn bip49_and_bip44_btc_vectors() {
    let m = ParsedMnemonic::parse(ABANDON_12).unwrap();
    let seed = m.to_seed("");

    let nested =
        derive_profile_batch(seed.expose(), CoinProfile::BitcoinNestedSegwit, 0, 0, 0, 0).unwrap();
    assert_eq!(nested.master_fingerprint.as_deref(), Some("73c5da0a"));
    assert!(nested.slip132_xpub.as_deref().unwrap().starts_with("ypub"));
    assert!(
        nested
            .slip132_xprv
            .as_ref()
            .unwrap()
            .expose()
            .starts_with("yprv")
    );
    assert!(
        nested
            .output_descriptor
            .as_deref()
            .unwrap()
            .starts_with("sh(wpkh([73c5da0a/49h/0h/0h]")
    );
    assert_eq!(nested.entries[0].path, "m/49'/0'/0'/0/0");
    assert_eq!(
        nested.entries[0].address,
        "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"
    );

    let legacy =
        derive_profile_batch(seed.expose(), CoinProfile::BitcoinLegacy, 0, 0, 0, 0).unwrap();
    assert_eq!(legacy.entries[0].path, "m/44'/0'/0'/0/0");
    assert_eq!(
        legacy.entries[0].address,
        "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
    );
}

#[test]
fn ethereum_eip55_derivation_vector() {
    let m = ParsedMnemonic::parse(ABANDON_12).unwrap();
    let seed = m.to_seed("");

    let eth = derive_profile_batch(seed.expose(), CoinProfile::Ethereum, 0, 0, 0, 1).unwrap();
    assert_eq!(eth.entries[0].path, "m/44'/60'/0'/0/0");
    assert_eq!(
        eth.entries[0].address,
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );
    assert!(eth.entries[0].private_key.expose().starts_with("0x"));
    assert_ne!(eth.entries[0].address, eth.entries[1].address);
}

#[test]
fn litecoin_and_solana_presets_and_custom_paths() {
    let m = ParsedMnemonic::parse(ABANDON_12).unwrap();
    let seed = m.to_seed("");

    let ltc_seg =
        derive_profile_batch(seed.expose(), CoinProfile::LitecoinSegwit, 0, 0, 0, 2).unwrap();
    assert_eq!(ltc_seg.entries.len(), 3);
    assert!(ltc_seg.entries[0].address.starts_with("ltc1q"));
    assert_ne!(ltc_seg.entries[0].address, ltc_seg.entries[1].address);

    let ltc_leg =
        derive_profile_batch(seed.expose(), CoinProfile::LitecoinLegacy, 0, 0, 0, 0).unwrap();
    assert!(ltc_leg.entries[0].address.starts_with('L'));

    let sol = derive_profile_batch(seed.expose(), CoinProfile::Solana, 0, 0, 0, 1).unwrap();
    assert_eq!(sol.entries[0].path, "m/44'/501'/0'/0'");
    assert_eq!(sol.entries[1].path, "m/44'/501'/1'/0'");
    assert_eq!(
        bs58::decode(&sol.entries[0].address)
            .into_vec()
            .unwrap()
            .len(),
        32
    );
    assert_eq!(
        bs58::decode(sol.entries[0].wif_or_keypair.as_ref().unwrap().expose())
            .into_vec()
            .unwrap()
            .len(),
        64
    );
    assert_ne!(sol.entries[0].address, sol.entries[1].address);
    assert!(sol.account_xpub.is_none());

    // Custom path on Solana with unhardened segment must fail.
    let bad_sol = DerivationPath::from_str("m/44'/501'/0'/0").unwrap();
    assert!(derive_custom_path(seed.expose(), CoinProfile::Solana, &bad_sol).is_err());

    // Custom path on BTC segwit matches preset derivation.
    let custom_btc = DerivationPath::from_str("m/84'/0'/0'/0/0").unwrap();
    let d = derive_custom_path(seed.expose(), CoinProfile::BitcoinSegwit, &custom_btc).unwrap();
    assert_eq!(
        d.entries[0].address,
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
}
