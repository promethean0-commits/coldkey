# coldkey

**`OFFLINE / NO-NET`** — A FOSS (`MIT OR Apache-2.0`), offline-first multi-coin cryptographic wallet and key generator CLI/TUI written in pure Rust.

> [!WARNING]
> **Security Disclaimer:** `coldkey` has **not** undergone an independent third-party security audit. For significant funds, always use a dedicated **hardware wallet** and verify key generation on an **air-gapped machine** (ideally booted from a live OS with networking physically disabled). Never enter real seed phrases on an internet-connected or untrusted computer.

---

## Security & Offline Guarantees

- **Zero networking:** No HTTP, RPC, TLS, DNS, or socket client crates are included directly or transitively (verify with `cargo tree`). The TUI and CLI display an `OFFLINE / NO-NET` indicator.
- **Memory hygiene:** Mnemonics, passphrases, seeds, private keys, chain codes, and entropy buffers are wrapped in `zeroize` (`Zeroize` / `ZeroizeOnDrop`) types with redacted `Debug` output. Secrets are never logged or written to disk by default.
- **Masked by default:**
  - In the TUI, mnemonics, passphrases, `xprv`, private keys, WIFs/keypairs, and secret QR codes stay masked until you explicitly press `r` (and auto-mask when switching tabs by default).
  - In the CLI, `generate` and `derive` redact secrets unless you explicitly pass `--reveal-secrets`.
- **Safe QR rendering:** Uses `Colors::Inverted` for dark-terminal contrast, quiet-zone padding, and a terminal-size guard fallback if the pane is too small to scan cleanly. Secret QR codes display a high-contrast security warning banner and remain hidden until explicitly revealed.

---

## Supported Coins & Derivation Paths

| Profile ID | Coin / Standard | Curve | Preset Path | Address Format |
|---|---|---|---|---|
| `btc-segwit` | Bitcoin Native SegWit (BIP84) | secp256k1 (BIP32) | `m/84'/0'/0'/0/i` | `bc1q...` (Bech32 v0) |
| `btc-taproot` | Bitcoin Taproot (BIP86) | secp256k1 (BIP32 + BIP341) | `m/86'/0'/0'/0/i` | `bc1p...` (Bech32m v1) |
| `btc-nested` | Bitcoin Nested SegWit (BIP49) | secp256k1 (BIP32) | `m/49'/0'/0'/0/i` | `3...` (P2SH-P2WPKH) |
| `btc-legacy` | Bitcoin Legacy (BIP44) | secp256k1 (BIP32) | `m/44'/0'/0'/0/i` | `1...` (P2PKH) |
| `eth` | Ethereum / EVM (BIP44) | secp256k1 (BIP32) | `m/44'/60'/0'/0/i` | `0x...` (EIP-55 checksummed) |
| `ltc-segwit` | Litecoin Native SegWit (BIP84) | secp256k1 (BIP32) | `m/84'/2'/0'/0/i` | `ltc1q...` (Bech32 v0) |
| `ltc-legacy` | Litecoin Legacy (BIP44) | secp256k1 (BIP32) | `m/44'/2'/0'/0/i` | `L...` (P2PKH) |
| `sol` | Solana (SLIP-0010) | Ed25519 (hardened only) | `m/44'/501'/i'/0'` | Base58 public key |

Custom BIP32 / SLIP-0010 paths are supported in both the TUI (`u` in Derive tab) and CLI (`--path`). Ed25519 paths enforce hardened-only segments per SLIP-0010.

---

## Entropy Mixing Formula

By default, `coldkey` uses the OS CSPRNG (`getrandom`) directly for `12` (128-bit), `15` (160-bit), `18` (192-bit), `21` (224-bit), or `24` (256-bit) word mnemonics.

When optional user entropy is provided (hex bytes, dice rolls `1`–`6`, or custom seed material), it is combined with OS CSPRNG bytes via domain-separated SHA-256:

```text
entropy = SHA-256("coldkey-entropy-v1" || len_be64(os) || os || len_be64(user) || user)[..target_len]
```

Because OS CSPRNG bytes are always mixed in, weak or biased user input can never reduce entropy below OS CSPRNG strength.

---

## Build & Run

Requires Rust 1.88+ (pure-Rust crypto — no C compiler needed for normal builds).

```bash
# Build release binary (LTO, codegen-units=1, stripped)
cargo build --release

# Launch interactive TUI (default)
./target/release/coldkey
```

### TUI Navigation

- `Tab` / `Shift+Tab` or `1`–`5`: Switch tabs (`Generate`, `Recover`, `Derive`, `QR`, `Settings`)
- `r`: Toggle secret reveal/hide (masked by default)
- `q` / `Esc`: Quit cleanly (restores terminal state; inside text-edit mode, `Esc` cancels editing first)

### Non-Interactive CLI Examples

```bash
# Generate a 24-word mnemonic (masked by default)
coldkey generate --words 24

# Explicitly reveal generated mnemonic as JSON
coldkey generate --words 12 --format json --reveal-secrets

# Validate a mnemonic via stdin (avoids shell history exposure)
printf '%s' "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  | coldkey validate --mnemonic-stdin

# Derive 5 Bitcoin Native SegWit addresses (private keys redacted by default)
printf '%s' "<mnemonic>" | coldkey derive --mnemonic-stdin --coin btc-segwit --start 0 --count 5

# Derive a custom Ethereum path as JSON (with explicit secret reveal)
printf '%s' "<mnemonic>" | coldkey derive --mnemonic-stdin --coin eth --path "m/44'/60'/0'/0/0" --format json --reveal-secrets

# Render a public QR code directly in a headless / Android shell
printf '%s' "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" | coldkey qr --data-stdin --label "BTC Receive"

# Secret QR codes are blocked unless --reveal-secrets is passed
printf '%s' "<secret>" | coldkey qr --data-stdin --secret --reveal-secrets

# Watch-only address derivation from an account zpub/ypub/xpub (no private keys required)
printf '%s' "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs" \
  | coldkey watch --xpub-stdin --count 5
```

Bitcoin `derive` output also includes the 4-byte `master_fingerprint`, SLIP-0132 extended keys (`zpub`/`zprv` for BIP84, `ypub`/`yprv` for BIP49 — private keys redacted by default), and a public watch-only `output_descriptor` (`wpkh(...)`, `tr(...)`, `sh(wpkh(...))`, `pkh(...)`).

---

## Release Binaries & Android Shell

Tagged releases (`v*`) build archives for all 3 desktop platforms plus static ARM and native Android targets:

- **Linux:** `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`
- **Android (Termux / `adb shell`):** `aarch64-linux-android`, `armv7-linux-androideabi` (or use the static `*-unknown-linux-musl` ARM build)
- **Windows:** `x86_64-pc-windows-msvc` (static CRT — no VC++ redistributable DLL required)
- **macOS:** `aarch64-apple-darwin`, `x86_64-apple-darwin`

**Running on Android (Termux):**
```bash
tar -xzf coldkey-vX.Y.Z-aarch64-linux-android.tar.gz
chmod +x coldkey-vX.Y.Z-aarch64-linux-android/coldkey
./coldkey-vX.Y.Z-aarch64-linux-android/coldkey
```
(In `adb shell`, push the static `aarch64-unknown-linux-musl` or `aarch64-linux-android` binary to `/data/local/tmp/coldkey`, run `chmod +x /data/local/tmp/coldkey`, and execute `/data/local/tmp/coldkey`.)

---

## Checksum Verification

Before running a downloaded release binary, verify its SHA-256 checksum against `SHA256SUMS` from the GitHub Release:

**Linux / macOS:**
```bash
sha256sum -c SHA256SUMS --ignore-missing
# (macOS without coreutils: shasum -a 256 -c SHA256SUMS --ignore-missing)
```

**Windows (PowerShell):**
```powershell
Get-FileHash .\coldkey-vX.Y.Z-x86_64-pc-windows-msvc.zip -Algorithm SHA256
# Compare the printed Hash against the matching line in SHA256SUMS
```

---

## Testing & Auditing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo tree
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
