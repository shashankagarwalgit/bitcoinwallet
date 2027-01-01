# Security & Test Vectors

[← Back to Wiki Home](./Home.md)

## Verified Official Test Vectors & Security Checklist

*All 27 automated unit tests pass against official Bitcoin and Electrum specifications.*

- Always test with `testnet` / `signet` / `regtest` before sending mainnet BTC.
- For high-value cold storage, download the release and disconnect from the internet (or run `npm run web` offline).
- Never share your seed phrase, WIF, `xprv`/`zprv`, or BIP-38 passphrase. Only share public addresses, `xpub`/`zpub`, or Output Descriptors (carefully — descriptors reveal balances/privacy).

| Standard | Verified Vector / Check |
| --- | --- |
| BIP-39 | Zero 128-bit entropy -> "abandon ... about", passphrase "TREZOR" -> exact 512-bit seed. |
| BIP-32 | Official Vector 1: m, m/0', m/0'/1, m/0'/1/2'/2/1000000000 xprv/xpub match. |
| BIP-44/49/84/86 | abandon...about -> 1LqB..., 37Vu..., bc1qcr8t..., zpub6rFR..., bc1p5cyx..., bc1p4qhjn... (exact spec). |
| Electrum v2+ | spesmilo/electrum test_mnemonic.py: prefix 100/01/101/102 detection + PBKDF2 seeds (with & without passphrase). |
| BIP-38 | Vectors #1 (uncompressed 6PRVW...) & #3 (compressed 6PYNK...) with passphrase "TestingOneTwoThree". |
| BIP-67 / BIP-380 | Lexicographical pubkey sorting + 8-char output descriptor checksum validation. |
| BIP-137 / BIP-340 / PSBT | All 4 BIP-137 modes, 64B Schnorr, ECDSA, P2WPKH + P2TR + 2-of-3 P2WSH combine/finalize. |
| Backups & Shamir | AES-256-GCM AAD/ciphertext tamper rejection, BSM1 checksum/duplicate/threshold checks, watch-only zero-leak check. |
