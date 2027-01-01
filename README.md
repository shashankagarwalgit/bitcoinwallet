# BTC Wallet Lab — Offline Bitcoin Wallet Generator (Node.js)

A comprehensive, offline-first Bitcoin wallet generator and cryptographic toolkit built in modern **Node.js (ESM, >= 20.19.0)** using audited libraries (`bitcoinjs-lib` v7, `bip32` v5, `ecpair` v3, `@bitcoinerlab/secp256k1`, `@scure/bip39`, `bech32`, `bs58check`, `qrcode`).

Includes a **programmatic library** (`src/`), an **interactive & scriptable CLI** (`bin/btc-wallet.js`), and a **local-only offline Web UI** (`127.0.0.1`, zero external network requests).

## Features

- **All Networks:** `mainnet`, `testnet` (Testnet3/4), `signet`, `regtest`
- **All Address Types:**
  - `P2PKH` Legacy Compressed (`1...` / `m...`, `n...`, BIP-44)
  - `P2PKH` Legacy Uncompressed (deprecated, with warning)
  - `P2SH-P2WPKH` Nested SegWit (`3...` / `2...`, BIP-49)
  - `P2WPKH` Native SegWit v0 Bech32 (`bc1q...` / `tb1q...`, BIP-84)
  - `P2TR` Taproot SegWit v1 Bech32m (`bc1p...` / `tb1p...`, BIP-86 key-path & BIP-341 script-path)
  - `P2PK` Satoshi-era raw script output
  - **Address Validator & Inspector** (Base58Check, Bech32 vs Bech32m enforcement per BIP-350, `scriptPubKey` hex & ASM)
  - **BIP-380 Output Descriptors** with 8-char checksum compute/verify
- **Private & Public Keys:**
  - CSPRNG generation (`crypto.randomBytes`) strictly verified to secp256k1 range `[1, n-1]`
  - Optional extra entropy mixing (SHA-256 of OS CSPRNG + user input — only adds entropy)
  - Physical dice (`1-6`) and coin flip (`H/T/0/1`) deterministic entropy mode
  - Formats: Hex, WIF Compressed & Uncompressed, Decimal, Binary (256-bit), Base64, Casascius Mini Private Key (`S...`)
  - Public keys: Compressed (33B), Uncompressed (65B), X-Only (32B, BIP-340), Tweaked Taproot Output Key (`Q = P + tG`, BIP-341), `HASH160`, `SHA-256`, BIP-32 Fingerprint
  - **SLIP-0132 Extended Key Converter:** `xpub` ↔ `ypub` ↔ `zpub` ↔ `Ypub` ↔ `Zpub` and `tpub` ↔ `upub` ↔ `vpub` ↔ `Upub` ↔ `Vpub`
- **Seed Phrase & HD Derivation:**
  - **BIP-39:** 12 / 15 / 18 / 21 / 24 words across all **10 official languages**, optional passphrase, detailed validator with typo suggestions
  - **BIP-32 / 44 / 49 / 84 / 86:** Full multi-standard HD wallet derivation, custom paths, and **watch-only derivation** strictly from `xpub`/`ypub`/`zpub`/etc.
  - **BIP-85:** Deterministic child BIP-39 mnemonics, WIF keys, XPRVs, and raw hex
- **Multisig Vaults (M-of-N):**
  - Script types: `p2sh`, `p2sh-p2wsh`, `p2wsh`, and `p2tr-multi-a` (BIP-342 `OP_CHECKSIGADD` Tapscript)
  - **BIP-67** deterministic lexicographical key sorting
  - Fresh BIP-48 cosigner generator OR coordinator mode from existing pubkeys/xpubs/Zpubs
  - Exports **BIP-380/383 output descriptors**, **BSMS 1.0 (BIP-129)** config, and Coldcard/Sparrow-compatible wallet config
- **Backup, Encryption & Recovery:**
  - **Encrypted Vault Backup (`.btcwallet.json`):** `AES-256-GCM` authenticated encryption + `scrypt` KDF + AAD metadata binding + SHA-256 integrity check
  - **BIP-38 (`6P...`):** Passphrase-protected private key encryption & decryption (non-EC-multiplied `0x0142`, compressed & uncompressed)
  - **Shamir's Secret Sharing (GF(256)):** Checksummed `BSM1` share format (distinct from SLIP-0039) with corruption, mismatch, duplicate, and threshold checks
  - **Watch-Only Export** (strips all mnemonics, seeds, WIFs, private keys, and `xprv`s)
  - **CSV Export** & **Printable Offline Paper Wallet HTML** (inline SVG QR codes, strict CSP, zero external requests)
- **Signing, PSBT & Tooling:**
  - **BIP-137** Bitcoin message sign/verify (`p2pkh`, `p2pkh-uncompressed`, `p2sh-p2wpkh`, `p2wpkh`)
  - **BIP-340 Schnorr** & raw **ECDSA** sign/verify
  - **BIP-174 PSBT** create, inspect, sign (single-sig, Taproot key-path, multisig), combine, finalize, extract raw tx, and **vsize/fee estimator**
  - **Algorithms Lab:** `sha256`, `hash256`, `ripemd160`, `hash160`, `sha512`, `hmac-sha512`, `pbkdf2-sha512`, `tagged-hash`, `taproot-tweak`, `base58`/`base58check`, `bech32`/`bech32m`, `descriptor-checksum`, `secp256k1-info`
  - **QR Codes** (terminal Unicode, SVG, PNG, Data URL) & **BIP-21** payment URIs
  - **Multi-core Vanity Address Generator** (`node:worker_threads`) with alphabet validation & difficulty estimation

## Quick Start

```bash
npm install
npm test
```

### Interactive CLI Menu

```bash
npm start
# or
node bin/btc-wallet.js
```

### Local Offline Web UI

```bash
npm run web
# Opens server strictly on http://127.0.0.1:3847
```

- Bound strictly to `127.0.0.1` (no LAN exposure)
- DNS-rebinding `Host` header validation
- Per-session CSRF token (`X-Session-Token`) required on `/api/*`
- Strict Content Security Policy (`default-src 'self'`), `Cache-Control: no-store`, zero external calls, zero secret logging

### Common CLI Examples

```bash
# Generate 24-word HD wallet (masked secrets in terminal) + encrypted backup + printable paper wallet
node bin/btc-wallet.js generate -w 24 -n mainnet --hide-secrets --out vault.btcwallet.json --encrypt "StrongPassphrase!" --paper paper.html

# Generate single keypair with ALL formats & ALL 6 address types
node bin/btc-wallet.js single --json

# Generate 2-of-3 Native SegWit (P2WSH) multisig vault
node bin/btc-wallet.js multisig create -m 2 -n 3 -t p2wsh --out multisig.json

# Watch-only address derivation from zpub/xpub/ypub
node bin/btc-wallet.js derive --xpub zpub6... --count 10

# Inspect any address, pubkey, WIF, hex key, or extended key
node bin/btc-wallet.js inspect bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu

# Convert extended key SLIP-0132 prefix
node bin/btc-wallet.js convert xpub6... zpub

# BIP-38 encrypt / decrypt
node bin/btc-wallet.js bip38 encrypt L44B5... -p "MyPassphrase"
node bin/btc-wallet.js bip38 decrypt 6PYNK... -p "MyPassphrase"

# Shamir GF(256) split & reconstruct
node bin/btc-wallet.js shamir split "word1 word2 ..." -m 2 -n 3
node bin/btc-wallet.js shamir reconstruct BSM1-... BSM1-...

# BIP-85 deterministic child 12-word mnemonic
node bin/btc-wallet.js bip85 -m "abandon ... about" --app bip39 -w 12 -i 0

# Sign / verify BIP-137 message (or --scheme schnorr / ecdsa)
node bin/btc-wallet.js sign "Hello Bitcoin" -k L44B5... -t p2wpkh
node bin/btc-wallet.js verify "Hello Bitcoin" "<base64-sig>" -a bc1q...

# Cryptographic algorithms & fee estimation
node bin/btc-wallet.js algo hash160 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 --encoding hex
node bin/btc-wallet.js algo info
node bin/btc-wallet.js psbt fee --input-type p2tr --inputs 2 --outputs 2 --rate 12

# QR code (terminal or PNG/SVG) & BIP-21 URI
node bin/btc-wallet.js qr bc1q... --amount 0.05 --label "Cold Storage" --out payment.svg

# Multi-core vanity address generator
node bin/btc-wallet.js vanity sat -t p2wpkh
```

### Programmatic Usage

```js
import {
  generateFullHDWallet,
  generateSingleKeyWallet,
  generateMultisigVault,
  encryptWalletBackup,
  decryptWalletBackup,
  splitSecret,
  reconstructSecret,
  signBitcoinMessage,
  verifyBitcoinMessage,
} from './src/index.js';

const wallet = generateFullHDWallet({ words: 24, network: 'mainnet', addressCount: 3 });
console.log(wallet.accounts.bip84.addresses[0].address); // bc1q...
console.log(wallet.accounts.bip86.addresses[0].address); // bc1p...
```

## Security Notes

- Always generate real mainnet cold-storage keys on an **air-gapped, offline** machine.
- Never paste production seed phrases or private keys into untrusted environments or commit `*.btcwallet.json` backups (already ignored by [`.gitignore`](.gitignore)).
- Verify your recovery backups (encrypted vault, BIP-38 passphrase, or Shamir shares) before funding significant amounts.
- Note: `p2tr-multi-a` uses BIP-342 `OP_CHECKSIGADD` Tapscript script-path multisig with the BIP-341 unspendable NUMS internal key (non-interactive, distinct from interactive MuSig2).
- Note: Shamir sharing in [`src/shamir.js`](src/shamir.js) uses GF(256) with polynomial `0x11b` and `BSM1` checksummed shares (distinct from SLIP-0039).
- Note: BIP-38 supports non-EC-multiplied keys (`0x0142`, compressed & uncompressed). EC-multiplied (`0x0143`) is not implemented.

## License

MIT
