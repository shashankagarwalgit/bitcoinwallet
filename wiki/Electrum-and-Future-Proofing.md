# Overview & Future-Proof

[← Back to Wiki Home](./Home.md)

## Why Electrum Warns About BIP-39 — And How This App Is Future-Proof

*Understanding Electrum versioned seeds vs BIP-39 vs BIP-380 Output Descriptors vs Taproot.*

When you import a BIP-39 seed phrase into Electrum (by checking "BIP39 seed"), Electrum displays a warning stating that BIP-39 seeds are discouraged and may not be supported in future versions. This is NOT because your BIP-39 seed is mathematically insecure — it is because Electrum uses a different Seed Version System.

BIP-39 embeds a SHA-256 checksum tightly coupled to a fixed 2048-word list and contains NO version number. Given 12 or 24 BIP-39 words alone, a wallet cannot tell whether funds live on Legacy (BIP-44), Nested SegWit (BIP-49), Native SegWit (BIP-84), or Taproot (BIP-86) paths.

BTC Wallet Lab solves this permanently by supporting ALL THREE pillars of future-proof Bitcoin self-custody: (1) Native Electrum v2+ versioned seeds (prefix "100" SegWit & "01" Standard) with zero warnings in Electrum, (2) Universal BIP-39 seeds for hardware wallets (Trezor, Ledger, Coldcard, BitBox, Sparrow, Nunchuk), and (3) BIP-380 Output Descriptors with 8-character checksums that eliminate path/script ambiguity forever.

| Standard | Electrum Warning? | Checksum / Prefix | PBKDF2 Salt | Derivation Path | Best Used For |
| --- | --- | --- | --- | --- | --- |
| Electrum v2+ SegWit | No (native default) | HMAC-SHA512 "Seed version" starts with "100" | "electrum" + passphrase | m/0'/0/i & m/0'/1/i | Warning-free Electrum restores |
| Electrum v2+ Standard | No (native default) | HMAC-SHA512 "Seed version" starts with "01" | "electrum" + passphrase | m/0/i & m/1/i | Legacy Electrum P2PKH wallets |
| BIP-39 + BIP-44/49/84/86 | Yes ("may be dropped") | SHA-256 checksum bits in final word | "mnemonic" + passphrase | m/{44,49,84,86}'/coin'/acct'/chain/i | Hardware wallets & universal portability |
| BIP-380 Output Descriptors | Watch-only standard | 8-char BCH checksum (#xxxxxxxx) | N/A | Explicitly embedded [fp/path]xpub | Permanent, unambiguous multisig/single-sig backups |

```js
import { buildFutureProofRecoveryKit } from './src/index.js';

const kit = buildFutureProofRecoveryKit({ network: 'mainnet', addressCount: 3 });
console.log('Electrum (100) seed:', kit.electrum.mnemonic);
console.log('BIP-39 (24w) seed:  ', kit.bip39.mnemonic);
console.log('BIP-84 descriptor:  ', kit.descriptors.bip84Receive);
console.log('BIP-86 descriptor:  ', kit.descriptors.bip86Receive);
```

## Client-Side & Air-Gapped Architecture

*How the exact same pure-JS @noble cryptographic core powers Node.js, CLI, and GitHub Pages.*

All core cryptography uses audited pure JavaScript libraries: @bitcoinerlab/secp256k1 (@noble/curves), bitcoinjs-lib v7, bip32 v5, ecpair v3, @scure/bip39, @noble/hashes v2 (SHA-256, SHA-512, RIPEMD-160, HMAC, PBKDF2, scrypt), and @noble/ciphers v2 (AES-256-GCM, AES-256-ECB).

On GitHub Pages, 100% of key generation, derivation, encryption, signing, and QR rendering executes directly inside your browser via Web Crypto (crypto.getRandomValues). Zero network requests are ever made and zero private keys ever leave your device.

For maximum cold-storage security, you can also run locally via `npm run web` (bound strictly to 127.0.0.1 with strict CSP + per-session CSRF token) or from the terminal via `node bin/btc-wallet.js` on an air-gapped machine.

## Long-Term & Post-Quantum Readiness

*Practical self-custody habits that protect funds across decades of Bitcoin upgrades.*

- Never reuse addresses: P2PKH and P2WPKH addresses hide your raw public key behind HASH160 until you spend from them. Fresh addresses minimize quantum key exposure.
- Prefer BIP-380 Output Descriptors over memorizing derivation paths: Bitcoin Core v23+, Sparrow, Coldcard, Liana, and Nunchuk all support descriptor-based recovery.
- Know the Taproot tradeoff: Taproot (P2TR bc1p...) reveals the tweaked x-only public key directly in the output scriptPubKey, gaining Schnorr efficiency, smaller fees, and Tapscript flexibility (multi_a, timelocks, Miniscript) while trading away the pre-spend hash shield.
- Watch emerging proposals such as BIP-360 (Pay-to-Quantum-Resistant-Hash) if/when Bitcoin adopts post-quantum signature opcodes in future soft forks.
