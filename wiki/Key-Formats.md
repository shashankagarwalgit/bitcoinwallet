# Keys & Formats

[← Back to Wiki Home](./Home.md)

## Private Key Formats Explained

*Every scalar and serialized private key representation supported by src/keys.js and src/bip38.js.*

| Format | Prefix / Length | Compression Flag | Description & Usage |
| --- | --- | --- | --- |
| Raw Scalar (Hex) | 64 hex chars (32 bytes) | Implicit | 256-bit integer d satisfying 1 <= d < n (secp256k1 order). Core mathematical secret. |
| Decimal (BigInt) | 1–78 decimal digits | Implicit | Base-10 representation of scalar d. Useful for auditing range [1, n-1]. |
| Binary (Bitstring) | 256 chars of 0/1 | Implicit | Exact 256-bit binary encoding for physical coin-flip inspection. |
| Base64 | 44 chars | Implicit | Compact binary-to-text representation of raw 32-byte key. |
| WIF Compressed | K or L (mainnet) / c (test), 52 chars | 0x01 suffix byte | Base58Check(version \|\| priv \|\| 0x01). Standard modern import format for P2PKH/SegWit/Taproot. |
| WIF Uncompressed | 5 (mainnet) / 9 (test), 51 chars | None | Legacy pre-2012 format generating 65-byte uncompressed pubkeys. Larger tx fees; deprecated. |
| Mini Private Key | Starts with "S", 22/26/30 chars | Compressed | Casascius physical-coin format. Valid iff SHA-256(key + "?")[0] == 0x00; priv = SHA-256(key). |
| BIP-38 Encrypted | Starts with "6P", 58 chars | Flag 0xE0 / 0xC0 | Passphrase-encrypted WIF via scrypt (N=16384, r=8, p=8) + AES-256-ECB (0x0142 mode). |

## Public Key & Extended Key Formats (SLIP-0132)

*Compressed, uncompressed, x-only, Taproot tweaked keys, and xprv/yprv/zprv/Yprv/Zprv hierarchies.*

| Format | Size / Prefix | Usage |
| --- | --- | --- |
| Compressed Public Key | 33 bytes (02... even y, 03... odd y) | Standard ECDSA key used in P2PKH, P2SH-P2WPKH, P2WPKH, P2WSH multisig. |
| Uncompressed Public Key | 65 bytes (04 \|\| x \|\| y) | Legacy SEC 1 encoding. Wastes 32 bytes per input; avoid for new wallets. |
| X-Only Public Key (BIP-340) | 32 bytes (no prefix) | Used in Schnorr BIP-340 and Taproot internal key P (assumes even y coordinate). |
| Taproot Tweaked Key (Q) | 32 bytes + parity bit | Q = P + TaggedHash("TapTweak", P \|\| merkleRoot) * G. Committed directly in bc1p... outputs. |
| xpub / xprv (0x0488B21E / ADE4) | 111 Base58Check chars | BIP-32 root & BIP-44 Legacy account keys (testnet: tpub / tprv). |
| ypub / yprv (0x049D7CB2 / 7878) | SLIP-0132 | BIP-49 Nested SegWit P2SH-P2WPKH account keys (testnet: upub / uprv). |
| zpub / zprv (0x04B24746 / 430C) | SLIP-0132 | BIP-84 Native SegWit P2WPKH & Electrum SegWit account keys (testnet: vpub / vprv). |
| Ypub / Yprv (0x0295B43F / B005) | SLIP-0132 | BIP-48 Multisig P2SH-P2WSH account keys (testnet: Upub / Uprv). |
| Zpub / Zprv (0x02AA7ED3 / 7A99) | SLIP-0132 | BIP-48 Multisig P2WSH account keys (testnet: Vpub / Vprv). |
| Key Fingerprint | 4 bytes (8 hex chars) | First 4 bytes of HASH160(compressedPubkey). Identifies keys in BIP-32/380 descriptors & PSBTs. |
