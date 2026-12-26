use std::io::Write;
use std::process::{Command, Stdio};

const ABANDON_12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_coldkey"))
}

#[test]
fn generate_masks_by_default_and_reveals_explicitly() {
    let out = bin()
        .args(["generate", "--words", "12", "--format", "json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["mode"], "OFFLINE / NO-NET");
    assert_eq!(json["word_count"], 12);
    assert_eq!(json["secrets_revealed"], false);
    assert!(json["mnemonic"].as_str().unwrap().contains("••••"));

    let rev = bin()
        .args([
            "generate",
            "--words",
            "12",
            "--format",
            "json",
            "--reveal-secrets",
        ])
        .output()
        .unwrap();
    assert!(rev.status.success());
    let rev_json: serde_json::Value = serde_json::from_slice(&rev.stdout).unwrap();
    assert_eq!(rev_json["secrets_revealed"], true);
    let phrase = rev_json["mnemonic"].as_str().unwrap();
    assert_eq!(phrase.split_whitespace().count(), 12);
    assert!(!phrase.contains("••••"));
}

#[test]
fn validate_valid_and_invalid_via_stdin() {
    let mut child = bin()
        .args(["validate", "--mnemonic-stdin", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(ABANDON_12.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["valid"], true);
    assert_eq!(json["word_count"], 12);

    let mut bad = bin()
        .args(["validate", "--mnemonic-stdin", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    bad.stdin
        .as_mut()
        .unwrap()
        .write_all(b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon")
        .unwrap();
    let bad_out = bad.wait_with_output().unwrap();
    assert!(!bad_out.status.success());
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_json: serde_json::Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);
}

#[test]
fn derive_redacts_secrets_by_default_and_matches_vectors() {
    let mut child = bin()
        .args([
            "derive",
            "--mnemonic-stdin",
            "--coin",
            "btc-segwit",
            "--start",
            "0",
            "--count",
            "2",
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(ABANDON_12.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["secrets_revealed"], false);
    assert_eq!(json["account_xprv"], "[REDACTED]");
    assert_eq!(
        json["entries"][0]["address"],
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert_eq!(json["entries"][0]["private_key"], "[REDACTED]");
    assert_eq!(json["entries"][0]["wif_or_keypair"], "[REDACTED]");

    let mut rev = bin()
        .args([
            "derive",
            "--mnemonic-stdin",
            "--coin",
            "btc-segwit",
            "--start",
            "0",
            "--count",
            "1",
            "--format",
            "json",
            "--reveal-secrets",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    rev.stdin
        .as_mut()
        .unwrap()
        .write_all(ABANDON_12.as_bytes())
        .unwrap();
    let rev_out = rev.wait_with_output().unwrap();
    assert!(rev_out.status.success());
    let rev_json: serde_json::Value = serde_json::from_slice(&rev_out.stdout).unwrap();
    assert_eq!(rev_json["secrets_revealed"], true);
    assert_eq!(
        rev_json["entries"][0]["wif_or_keypair"],
        "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"
    );
}

#[test]
fn derive_custom_path_table_output_offline_banner() {
    let mut child = bin()
        .args([
            "derive",
            "--mnemonic-stdin",
            "--coin",
            "eth",
            "--path",
            "m/44'/60'/0'/0/0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(ABANDON_12.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("OFFLINE / NO-NET"));
    assert!(text.contains("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"));
    assert!(text.contains("[REDACTED]"));
}
