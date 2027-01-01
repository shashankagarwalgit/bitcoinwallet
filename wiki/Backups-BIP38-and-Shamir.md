# Backups, BIP-38 & Shamir

[← Back to Wiki Home](./Home.md)

## Backup Formats: Vault AES-256-GCM vs BIP-38 vs Shamir GF(256)

*Choosing the right defense-in-depth backup layer for cold storage.*

- Encrypted Vault (`.btcwallet.json`): Uses `scrypt` (N=32768, r=8, p=1) + `AES-256-GCM` with 32-byte random salt, 12-byte IV, authenticated AAD metadata binding, and SHA-256 plaintext verification. Safe for multi-copy redundant digital backups when paired with a high-entropy passphrase.
- BIP-38 (`6P...`): Industry standard for encrypting a single private key onto a paper wallet. Note: This repo implements non-EC-multiplied (`0x0142`) keys only.
- Shamir Secret Sharing (GF(256)): Splits any seed/WIF into N checksummed `BSM1` shares requiring any M to reconstruct. Distinct from SLIP-0039 — save the reconstruction rules/tool alongside shares!
- Paper Wallet HTML: Self-contained single HTML file with inline SVG QR codes and `Content-Security-Policy: default-src 'none'` — zero network assets.
