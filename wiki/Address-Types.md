# Address Types

[← Back to Wiki Home](./Home.md)

## All Bitcoin Address Types Compared

*Exact encoding, prefix, scriptPubKey template, descriptor syntax, and typical spend weight.*

Per BIP-350, Witness v0 addresses (P2WPKH, P2WSH) MUST use Bech32 checksum constant 1, while Witness v1–v16 addresses (Taproot P2TR) MUST use Bech32m checksum constant 0x2bc830a3. `inspectAddress()` strictly enforces this rule and rejects mismatched encodings.

Bech32/Bech32m addresses are strictly case-insensitive when normalized (all lowercase OR all uppercase; mixed-case is invalid) and forbid characters `1`, `b`, `i`, `o` in the data portion. Base58Check forbids `0`, `O`, `I`, `l`.

| Type | Mainnet / Testnet Prefix | Encoding | Standard Path | scriptPubKey ASM | Spend Size | Fee vs Legacy |
| --- | --- | --- | --- | --- | --- | --- |
| P2PK | None (raw script) | Raw Script | N/A (Satoshi-era) | <pubkey> OP_CHECKSIG | ~114 vB | Special |
| P2PKH (Legacy) | 1... / m..., n... | Base58Check (0x00 / 0x6F) | m/44'/coin'/0'/chain/i | OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG | 148 vB | 100% (baseline) |
| P2PKH Uncompressed | 1... / m..., n... | Base58Check | Pre-BIP-44 | Same (65B pubkey in sig) | ~180 vB | ~122% (avoid) |
| P2SH-P2WPKH | 3... / 2... | Base58Check (0x05 / 0xC4) | m/49'/coin'/0'/chain/i | OP_HASH160 <20B> OP_EQUAL | 91 vB | ~61% |
| P2WPKH (Native SegWit) | bc1q... / tb1q... (42 chars) | Bech32 (BIP-173, v0) | m/84'/coin'/0'/chain/i | OP_0 <20B hash160> | 68 vB | ~46% |
| P2WSH (SegWit Script) | bc1q... / tb1q... (62 chars) | Bech32 (BIP-173, v0) | m/48'/coin'/0'/2' | OP_0 <32B sha256(script)> | Varies (multisig) | Much lower than P2SH |
| P2TR (Taproot) | bc1p... / tb1p... (62 chars) | Bech32m (BIP-350, v1) | m/86'/coin'/0'/chain/i | OP_1 <32B tweaked xOnly> | 57.5 vB | ~39% (lowest) |
| P2TR multi_a (Tapscript) | bc1p... / tb1p... (62 chars) | Bech32m (BIP-350, v1) | m/48'/coin'/0'/3' (custom) | OP_1 <32B output key> | Depends on M-of-N | Best privacy/scaling |
