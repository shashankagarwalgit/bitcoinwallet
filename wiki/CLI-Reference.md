# CLI Reference

[← Back to Wiki Home](./Home.md)

## Complete CLI Command Reference

*Every subcommand available in bin/btc-wallet.js.*

```bash
# Interactive Menu
node bin/btc-wallet.js

# Electrum v2+ Future-Proof Seeds (ZERO Electrum warnings!)
node bin/btc-wallet.js electrum generate -t segwit -w 12 -n mainnet
node bin/btc-wallet.js electrum detect "wild father tree ..."
node bin/btc-wallet.js electrum recovery-kit -n mainnet
node bin/btc-wallet.js electrum compare

# Full HD Wallet (BIP-39 + BIP-44/49/84/86)
node bin/btc-wallet.js generate -w 24 -n mainnet --hide-secrets --out vault.btcwallet.json --encrypt "Pass!" --paper paper.html

# Single Key (all formats & all 6 address types) / Casascius Mini Key
node bin/btc-wallet.js single --json
node bin/btc-wallet.js single --mini 30

# Mnemonic, Custom BIP-32 Path, Watch-Only xpub & BIP-85
node bin/btc-wallet.js mnemonic generate -w 24 -l spanish
node bin/btc-wallet.js mnemonic validate "abandon ... about" --seed
node bin/btc-wallet.js derive --xpub zpub6... --count 10
node bin/btc-wallet.js bip85 -m "abandon ... about" --app bip39 -w 12 -i 0

# Inspect, Convert SLIP-0132, Multisig, Backup, BIP-38, Shamir
node bin/btc-wallet.js inspect bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
node bin/btc-wallet.js convert xpub6... zpub
node bin/btc-wallet.js multisig create -m 2 -n 3 -t p2wsh
node bin/btc-wallet.js restore vault.btcwallet.json -p "Pass!"
node bin/btc-wallet.js bip38 encrypt L44B5... -p "MyPass"
node bin/btc-wallet.js shamir split "secret..." -m 2 -n 3

# Sign / Verify, PSBT, Fee, Algorithms, QR, Vanity & Local Web UI
node bin/btc-wallet.js sign "Hello" -k L44B5... -t p2wpkh
node bin/btc-wallet.js psbt fee --input-type p2tr --inputs 2 --outputs 2 --rate 12
node bin/btc-wallet.js algo hash160 0279be... --encoding hex
node bin/btc-wallet.js qr bc1q... --amount 0.05 --label "Lab" --out pay.svg
node bin/btc-wallet.js vanity sat -t p2wpkh
node bin/btc-wallet.js serve -p 3847
```
