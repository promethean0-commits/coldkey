# Changelog

All notable changes to `coldkey` will be documented in this file.

## [0.3.0] - 2027-01-02

### Added
- **Watch-only public key derivation (`ExtendedPublicKey` / BIP32 `CKDpub`):**
  - Strict Base58Check decoding (`base58check_decode`) and extended public key parsing (`xpub`, `ypub`, `zpub`).
  - Full validation against official BIP32 Test Vector 5 (invalid checksum, version/prefix mismatch, zero depth with non-zero fingerprint/index, invalid secp256k1 point, and rejecting `xprv` in watch-only mode).
  - `ExtendedPrivateKey::neuter()` and `CKDpub` non-hardened derivation (explicitly rejecting hardened child segments).
- **New `coldkey watch` CLI subcommand:** Derive public receiving/change addresses directly from an account `xpub`/`ypub`/`zpub` with **zero** mnemonic or private keys in memory (`--xpub-stdin`, `--xpub-file`, `--xpub`, auto-inferred coin profile for `zpub`/`ypub`, `--change`, `--start`, `--end`, `--count`, `--format table|json`).
- **Tests:** Added official BIP32 Test Vector 5 validation tests, `CKDpub == N(CKDpriv)` equivalence check, and `coldkey watch` CLI integration tests (BIP84 `zpub`, Taproot `xpub`, and Solana rejection).

## [0.2.0] - 2027-01-01

### Added
- **Watch-only wallet metadata (`derive` CLI & TUI):**
  - 4-byte BIP32 `master_fingerprint` (lowercase hex, e.g. `73c5da0a` for the BIP39/84/86 test vector).
  - SLIP-0132 extended keys: `zpub`/`zprv` for Bitcoin Native SegWit (BIP84) and `ypub`/`yprv` for Bitcoin Nested SegWit (BIP49). Private `zprv`/`yprv` stay redacted by default.
  - Public Bitcoin output descriptors for preset accounts: `wpkh(...)`, `tr(...)`, `sh(wpkh(...))`, and `pkh(...)`.
- **New `coldkey qr` CLI subcommand:** Renders Unicode half-block QR codes directly to stdout for headless SSH and Android shell (`Termux` / `adb shell`) users. Includes `--data-stdin`/`--data-file`/`--data`, inverted dark-terminal contrast by default, quiet-zone toggle, and a `--secret` safety gate requiring `--reveal-secrets`.
- **New TUI QR targets:** Added `Account zpub / ypub (PUBLIC)` and `Output Descriptor (PUBLIC)` to the QR tab carousel.
- **GitHub Actions CI workflow** (`.github/workflows/ci.yml`) running `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, and the zero-networking crate audit on every push to `main` and pull request.
- **BIP32 seed length validation:** Explicitly enforces the recommended `16..=64` byte seed range in `ExtendedPrivateKey::from_seed`.

### Fixed
- **QR quiet-zone size guard mismatch:** `DEFAULT_QUIET_ZONE` was previously `2` modules per side while `tui-qrcode::QuietZone::Enabled` actually renders `4` modules per side (`+8` total). Borderline terminal sizes could clip the QR code. Updated `DEFAULT_QUIET_ZONE` to `4` and replaced the misleading `2`/`4` setting with an accurate `ON (4 modules/side)` / `OFF (0 modules)` toggle.

## [0.1.0] - 2026-12-26

### Added
- Initial offline-first pure-Rust wallet & key generator CLI/TUI (`MIT OR Apache-2.0`).
- OS CSPRNG BIP39 mnemonic generation (`12`/`15`/`18`/`21`/`24` words) with optional domain-separated SHA-256 user entropy mixing (hex, dice, custom).
- Multi-coin derivation presets: BTC (BIP84/86/49/44), ETH/EVM (EIP-55), LTC (BIP84/44), SOL (SLIP-0010 Ed25519).
- Memory hygiene (`zeroize` / `ZeroizeOnDrop`), default secret masking, interactive 5-tab `ratatui` TUI with `tui-qrcode`, and CLI subcommands (`generate`, `validate`, `derive`).
- 8-target cross-platform tag-triggered release workflow (Linux musl x86_64/aarch64/armv7, Android NDK aarch64/armv7, Windows static CRT, macOS aarch64/x86_64) with `SHA256SUMS`.
