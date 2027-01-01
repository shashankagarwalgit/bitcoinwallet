# Algorithms & Curves

[← Back to Wiki Home](./Home.md)

## secp256k1 & Bitcoin Hash/Signature Algorithms

*Domain parameters and ECDSA vs Schnorr BIP-340 comparison.*

| Property | ECDSA (Legacy / SegWit v0) | Schnorr (BIP-340 / Taproot v1) |
| --- | --- | --- |
| Curve | secp256k1: y² = x³ + 7 (mod p) | secp256k1: y² = x³ + 7 (mod p) |
| Public Key Size | 33 bytes (compressed) | 32 bytes (x-only, even Y) |
| Signature Size | 70–72 bytes (DER) / 64B compact | Fixed 64 bytes |
| Malleability | Fixed via BIP-62 low-S + SegWit | Non-malleable by design |
| Batch Verification | No | Yes |
| Linear Key Aggregation | No | Yes (enables MuSig2) |
