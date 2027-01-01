# Multisig, PSBT & Signing

[← Back to Wiki Home](./Home.md)

## Multisig, BIP-67, BSMS 1.0 & Tapscript multi_a

*How M-of-N vaults work across P2SH, P2SH-P2WSH, P2WSH, and P2TR multi_a.*

Multisig requires M-of-N independent keys to authorize a spend (e.g., 2-of-3 eliminates single points of failure while allowing loss of 1 backup). Always back up ALL N extended public keys (or the BIP-380 output descriptor / BSMS 1.0 configuration) alongside each cosigner seed — losing even one cosigner xpub prevents reconstructing addresses even if you hold M seeds!

BIP-67 sorts cosigner public keys lexicographically so every coordinator produces the exact same deposit address regardless of input order. Note: `p2tr-multi-a` implements non-interactive BIP-342 `OP_CHECKSIGADD` Tapscript script-path multisig with the BIP-341 unspendable NUMS internal key (distinct from interactive MuSig2 key aggregation).
