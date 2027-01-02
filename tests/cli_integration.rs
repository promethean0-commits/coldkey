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
    assert_eq!(json["master_fingerprint"], "73c5da0a");
    assert_eq!(json["account_xprv"], "[REDACTED]");
    assert_eq!(json["slip132_xprv"], "[REDACTED]");
    assert!(json["slip132_xpub"].as_str().unwrap().starts_with("zpub"));
    assert!(
        json["output_descriptor"]
            .as_str()
            .unwrap()
            .starts_with("wpkh([73c5da0a/84h/0h/0h]")
    );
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
        rev_json["slip132_xprv"],
        "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE"
    );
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

#[test]
fn qr_subcommand_public_and_secret_gate() {
    let mut pub_child = bin()
        .args(["qr", "--data-stdin", "--label", "BTC Receive"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    pub_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
        .unwrap();
    let pub_out = pub_child.wait_with_output().unwrap();
    assert!(pub_out.status.success());
    let pub_text = String::from_utf8(pub_out.stdout).unwrap();
    assert!(pub_text.contains("OFFLINE / NO-NET"));
    assert!(pub_text.contains("PUBLIC DATA"));
    assert!(pub_text.contains('█') || pub_text.contains('▀') || pub_text.contains('▄'));

    // Secret QR must fail without --reveal-secrets.
    let mut sec_blocked = bin()
        .args(["qr", "--data-stdin", "--secret"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sec_blocked
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"supersecret")
        .unwrap();
    let sec_blocked_out = sec_blocked.wait_with_output().unwrap();
    assert!(!sec_blocked_out.status.success());
    assert!(
        String::from_utf8(sec_blocked_out.stderr)
            .unwrap()
            .contains("--reveal-secrets")
    );

    // Secret QR succeeds with --reveal-secrets and prints warning banner.
    let mut sec_ok = bin()
        .args(["qr", "--data-stdin", "--secret", "--reveal-secrets"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    sec_ok
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"supersecret")
        .unwrap();
    let sec_ok_out = sec_ok.wait_with_output().unwrap();
    assert!(sec_ok_out.status.success());
    let sec_text = String::from_utf8(sec_ok_out.stdout).unwrap();
    assert!(sec_text.contains("SECURITY WARNING"));
}

#[test]
fn watch_subcommand_matches_derive_and_infers_profile() {
    // Official BIP84 account zpub for ABANDON_12 (m/84'/0'/0').
    let zpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    let mut child = bin()
        .args(["watch", "--xpub-stdin", "--count", "2", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(zpub.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["mode"], "OFFLINE / NO-NET");
    assert_eq!(json["watch_only"], true);
    assert_eq!(json["coin"], "btc-segwit");
    assert_eq!(
        json["entries"][0]["address"],
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert_eq!(
        json["entries"][1]["address"],
        "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
    );

    // Taproot account xpub produces official BIP86 address.
    let tr_xpub = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
    let tr_out = bin()
        .args([
            "watch",
            "--xpub",
            tr_xpub,
            "--coin",
            "btc-taproot",
            "--count",
            "1",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(tr_out.status.success());
    let tr_json: serde_json::Value = serde_json::from_slice(&tr_out.stdout).unwrap();
    assert_eq!(
        tr_json["entries"][0]["address"],
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );

    // Solana watch-only must fail cleanly.
    let sol_out = bin()
        .args(["watch", "--xpub", tr_xpub, "--coin", "sol"])
        .output()
        .unwrap();
    assert!(!sol_out.status.success());
    assert!(
        String::from_utf8(sol_out.stderr)
            .unwrap()
            .contains("secp256k1")
    );
}
