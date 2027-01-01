# BTC Wallet Lab — Future-Proof Bitcoin Wallet Generator & Wiki

A comprehensive, **100% client-side & offline-first** Bitcoin wallet generator, cryptographic toolkit, and full interactive Wiki built with modern **Node.js (ESM, >= 20.19.0)** and pure-JS audited libraries (`bitcoinjs-lib` v7, `bip32` v5, `ecpair` v3, `@bitcoinerlab/secp256k1`, `@scure/bip39`, `@noble/hashes` v2, `@noble/ciphers` v2, `bech32`, `bs58check`, `qrcode`).

Runs identically as:
1. **Live Static Web App on GitHub Pages** (`https://shashankagarwalgit.github.io/bitcoinwallet/`) — 100% browser execution via Web Crypto, zero backend, zero uploads!
2. **Programmatic Node.js Library** ([`src/index.js`](src/index.js)) & **Browser Bundle** ([`src/browser.js`](src/browser.js))
3. **Interactive & Scriptable CLI** ([`bin/btc-wallet.js`](bin/btc-wallet.js))
4. **Local Offline Server** (`npm run web`, bound strictly to `127.0.0.1`)

## Complete Wiki & Documentation

- Browse interactively inside the Web App (**Wiki & Docs** tab — live search, category filters, tables, copyable examples)
- Or read Markdown pages directly in [`wiki/Home.md`](wiki/Home.md):
  - [Electrum & Future-Proofing](wiki/Electrum-and-Future-Proofing.md)
  - [Electrum & BIP-39 Seeds](wiki/Electrum-and-BIP39-Seeds.md)
  - [Key Formats](wiki/Key-Formats.md)
  - [Address Types](wiki/Address-Types.md)
  - [Complete API & Function Reference](wiki/API-Reference.md)
  - [Multisig, PSBT & Signing](wiki/Multisig-PSBT-and-Signing.md)
  - [Backups, BIP-38 & Shamir](wiki/Backups-BIP38-and-Shamir.md)
  - [Algorithms & Curves](wiki/Algorithms-and-Curves.md)
  - [CLI Reference](wiki/CLI-Reference.md)
  - [Security & Test Vectors](wiki/Security-and-Test-Vectors.md)

## Why Electrum Warns About BIP-39 (And How This Is Future-Proof)

Electrum displays *"BIP39 seeds may not be supported in future versions"* because BIP-39 lacks an embedded version prefix and couples checksums to a fixed wordlist.

BTC Wallet Lab fixes this permanently by supporting **all three long-term standards**:
1. **Native Electrum v2+ Versioned Seeds (`src/electrum.js`)** — generates genuine prefix **`100`** (Native SegWit `bc1q...`, `m/0'/0/i`) and prefix **`01`** (Standard Legacy `1...`, `m/0/i`) seeds matching `spesmilo/electrum` (`HMAC-SHA512("Seed version", phrase)`, PBKDF2 salt `"electrum"`, skips BIP-39 checksum collisions). Opens in Electrum with **zero warnings**!
2. **Universal BIP-39 + BIP-44 / 49 / 84 / 86** — maximum portability across hardware wallets (Coldcard, Trezor, Ledger, BitBox, Sparrow, Nunchuk, BlueWallet).
3. **BIP-380 Output Descriptors (`#checksum`)** — eliminates derivation-path and script-type ambiguity permanently across Bitcoin Core v23+, Sparrow, Coldcard, and multisig setups.

Generate a **Future-Proof Recovery Kit** containing all three in one click in the Web UI or via:
```bash
node bin/btc-wallet.js electrum recovery-kit -n mainnet
```

## Highlights

- **Networks:** `mainnet`, `testnet` (Testnet3/4), `signet`, `regtest`
- **All Address Types:** `P2PKH` (compressed & uncompressed), `P2SH-P2WPKH`, `P2WPKH` (Bech32 v0), `P2WSH`, `P2TR` (Taproot Bech32m v1, key-path & script-path), `P2TR multi_a` (BIP-342 Tapscript), `P2PK`, plus strict BIP-350 validator/inspector
- **All Key Formats:** Hex, Decimal, Binary, Base64, WIF (compressed & uncompressed), Casascius Mini Private Key (`S...`), BIP-38 (`6P...`), Compressed (33B), Uncompressed (65B), X-Only (32B), Tweaked Taproot Key, and SLIP-0132 converter (`xpub`/`ypub`/`zpub`/`Ypub`/`Zpub` & testnet equivalents)
- **Seeds & HD:** Native Electrum v2+ (`100` / `01` / detection of `101` & `102`), BIP-39 (12–24 words, 10 languages, typo suggestions, dice/coin entropy), BIP-32/44/48/49/84/86, watch-only `xpub`/`zpub` derivation, BIP-85 child entropy
- **Multisig & PSBT:** M-of-N (`p2sh`, `p2sh-p2wsh`, `p2wsh`, `p2tr-multi-a`), BIP-67 sorting, BSMS 1.0, Coldcard config, BIP-174 PSBT inspect/sign/combine/finalize, fee/vsize estimator
- **Backups & Recovery:** `AES-256-GCM` + `scrypt` encrypted vault (`.btcwallet.json`), BIP-38 (`0x0142`), Shamir Secret Sharing over GF(256) (`BSM1` checksummed), watch-only sanitizer, CSV export, printable offline HTML paper wallet with inline SVG QR
- **Signing, Crypto & Tools:** BIP-137 (`p2pkh`/`p2pkh-uncompressed`/`p2sh-p2wpkh`/`p2wpkh`), BIP-340 Schnorr, ECDSA, 16+ interactive cryptographic algorithms, QR codes & BIP-21 URIs, vanity address generator

## Quick Start

```bash
npm install
npm test          # 27/27 tests (incl. official BIP-39/32/44/49/84/86/38/67/380 & Electrum vectors)
npm run build:web # Builds static GitHub Pages bundle into docs/
npm run docs:wiki # Regenerates wiki/*.md from public/wiki-data.js
npm start         # Interactive CLI menu
npm run web       # Local offline server at http://127.0.0.1:3847
```

## GitHub Pages Deployment

The repo includes both a pre-built static site in [`docs/`](docs/) and an automatic GitHub Actions workflow ([`.github/workflows/pages.yml`](.github/workflows/pages.yml)).

To enable the live site at `https://shashankagarwalgit.github.io/bitcoinwallet/`:
1. Open **Settings → Pages** in your GitHub repository (`https://github.com/shashankagarwalgit/bitcoinwallet/settings/pages`).
2. Under **Build and deployment → Source**, choose **GitHub Actions** (or **Deploy from a branch** → `main` / `/docs`).
3. Every push to `main` automatically runs tests, rebuilds `docs/`, and deploys the live site!

## Security Notes

- Always generate real mainnet cold-storage keys on an **air-gapped, offline** machine.
- Never commit `*.btcwallet.json` backups (ignored by [`.gitignore`](.gitignore)).
- Test recovery on small/testnet amounts before funding large values.
- `p2tr-multi-a` uses non-interactive BIP-342 `OP_CHECKSIGADD` Tapscript multisig (not interactive MuSig2).
- BIP-38 implements non-EC-multiplied (`0x0142`) keys only.
- Shamir sharing uses GF(256) `BSM1` checksummed shares (distinct from SLIP-0039).

## License

MIT
