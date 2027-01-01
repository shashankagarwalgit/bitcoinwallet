# BIP-39 & Electrum Seeds

[← Back to Wiki Home](./Home.md)

## Electrum v2+ Versioned Seed Mechanics

*Exact HMAC prefix verification, base-2048 encoding, PBKDF2 salt, and step-by-step restore guide.*

Electrum generates entropy of 132 bits (12 words) or 264 bits (24 words) encoded in LSBF base-2048 using the English 2048-word dictionary. It increments a nonce until HMAC-SHA512("Seed version", normalizedPhrase) starts with the required hex version prefix:

- `01` — Standard Legacy Wallet (P2PKH `1...`, derivation `m/0/i` receive, `m/1/i` change, `xprv`/`xpub`).
- `100` — Native SegWit Wallet (P2WPKH `bc1q...`, derivation `m/0'/0/i` receive, `m/0'/1/i` change, `zprv`/`zpub`).
- `101` — TrustedCoin 2FA Legacy (detected by `detectElectrumSeedType()`).
- `102` — TrustedCoin 2FA SegWit (detected by `detectElectrumSeedType()`).
- To avoid cross-standard confusion, `generateElectrumSeed()` skips any candidate that accidentally passes BIP-39 checksum validation (mirroring `spesmilo/electrum` `make_seed()`).
- Seed stretching uses PBKDF2-HMAC-SHA512 with 2048 iterations and salt `"electrum" + normalize(passphrase)` — DIFFERENT from BIP-39 which uses `"mnemonic" + passphrase`.

```js
// Restoring in Electrum Desktop/Mobile with ZERO warnings:
// 1. File -> New/Restore -> Standard Wallet
// 2. "I already have a seed"
// 3. Paste your prefix-100 Electrum phrase (DO NOT check BIP39!)
// 4. Confirm the first bc1q... address matches receiveAddresses[0].address
```

## BIP-39 Multi-Language & BIP-85 Child Entropy

*All 10 official wordlists, typo suggestions, physical dice/coin entropy, and deterministic child seeds.*

BIP-39 supports 12, 15, 18, 21, or 24 words (128, 160, 192, 224, or 256 bits of entropy) across English, Spanish, French, Italian, Japanese, Korean, Czech, Portuguese, Simplified Chinese, and Traditional Chinese. Physical dice rolls (1-6) and coin flips (H/T/0/1) are hashed with SHA-256 (Coldcard-compatible) and warn if entropy falls below target bits.

BIP-85 derives independent, deterministic child secrets from a single master BIP-32 root xprv so you only back up one master seed: BIP-39 child mnemonics (`m/83696968'/39'/lang'/words'/index'`), WIF keys (`m/83696968'/2'/index'`), XPRVs (`m/83696968'/32'/index'`), and raw hex (`m/83696968'/128169'/bytes'/index'`).
