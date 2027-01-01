# Complete Function Reference

[← Back to Wiki Home](./Home.md)

## Module: src/electrum.js (Future-Proof Seeds)

*Native Electrum v2+ versioned seed generation, detection, wallet derivation, and Recovery Kit.*

| Function | Parameters | Returns | Notes |
| --- | --- | --- | --- |
| normalizeElectrumText(text) | text: string | string | NFKD, lowercase, collapse whitespace runs to ASCII space. |
| electrumEncodeBigInt(num, wordlist?) | num: bigint, wordlist?: string[] | string | LSBF base-2048 encoding matching Electrum mnemonic_encode(). |
| electrumDecodeToBigInt(mnemonic, wordlist?) | mnemonic: string | bigint | Inverse of electrumEncodeBigInt(). |
| computeElectrumVersionHash(mnemonic) | mnemonic: string | string (hex) | HMAC-SHA512(key="Seed version", data=normalized). |
| isElectrumNewSeed(mnemonic, prefix?) | prefix = "01" | boolean | Checks whether HMAC version hash starts with prefix. |
| detectElectrumSeedType(mnemonic) | mnemonic: string | { validElectrum, seedType, seedPrefix, electrumWarning, ... } | Detects 100/101/102/01, bip39-only (with warning), or invalid. |
| electrumMnemonicToSeed(mnemonic, passphrase?) | passphrase = "" | { seed, seedHex, saltUsed } | PBKDF2-HMAC-SHA512 with salt "electrum" + passphrase (2048 rounds). |
| generateElectrumSeed(options?) | { seedType="segwit", words=12, extraEntropy? } | { mnemonic, seedPrefix, nonceAttempts, alsoValidBip39Checksum: false } | Skips BIP-39 checksum collisions like Electrum make_seed(). |
| generateElectrumWallet(options?) | { seedType, words, mnemonic?, passphrase?, network, addressCount } | Full wallet + zpub/xpub + descriptors + guide | Supports restore & fresh generation across mainnet/testnet/signet/regtest. |
| buildFutureProofRecoveryKit(options?) | { network, passphrase, electrumWords=12, bip39Words=24, addressCount=3 } | { electrum, bip39, descriptors, futureProofChecklist } | Combined Electrum + BIP-39 + BIP-380 recovery bundle. |
| getFutureProofComparison() | none | { whyElectrumWarnsAboutBip39, standards[] } | Structured comparison matrix. |

## Modules: src/mnemonic.js, src/hd.js & src/bip85.js

*BIP-39 phrases, BIP-32/44/49/84/86 accounts, watch-only xpub derivation, and BIP-85 child entropy.*

| Function | Parameters | Returns | Notes |
| --- | --- | --- | --- |
| listLanguages() | none | string[] | All 10 official BIP-39 language names. |
| getWordlist(language?) | language = "english" | string[] (2048 words) | Supports ISO aliases (en, es, fr, ja, ko, zh-cn, etc.). |
| generateMnemonicPhrase(options?) | { words=24, language, extraEntropy?, physicalInput?, physicalMode? } | { mnemonic, words, strengthBits, checksumBinary, entropyHex, source } | OS CSPRNG + optional user mix OR deterministic dice/coin/hex. |
| entropyHexToMnemonic(entropyInput, language?) | 16\|20\|24\|28\|32 bytes or hex | { mnemonic, strengthBits, entropyHex } | Direct BIP-39 encoding (used by official vectors). |
| validateMnemonicDetailed(mnemonic, language?) | language = "auto" | { valid, language, invalidWords[{index,word,suggestions}], entropyHex } | Levenshtein typo suggestions on invalid words. |
| mnemonicToSeedData(mnemonic, passphrase?, language?) | passphrase = "" | { seed: Uint8Array, seedHex, language, hasPassphrase } | PBKDF2-HMAC-SHA512("mnemonic" + passphrase, 2048). |
| createRootNode(input) | { mnemonic? \| seed?, passphrase?, network="mainnet" } | { root, seedHex, masterFingerprint, xprv, xpub } | Creates BIP-32 master key node. |
| deriveAccount(rootInfo, options?) | { standard="bip84", account=0, change=0, startIndex=0, count=5, customPath? } | Account + SLIP-0132 pub/prv + descriptors + addresses[] | Supports bip44, bip49, bip84, bip86. |
| derivePath(rootInfo, path, addressType?) | path e.g. "m/84'/0'/0'/0/0" | { path, depth, parentFingerprint, fingerprint, xprv, xpub, address, wif } | Handles arbitrary hardened/normal BIP-32 paths. |
| deriveWatchOnlyFromXpub(extPubKey, options?) | xpub/ypub/zpub/tpub/upub/vpub | { watchOnly: true, addressType, addresses[] } | Zero private keys touched; infers script type from prefix. |
| generateFullHDWallet(options?) | { words=24, language, passphrase, network, mnemonic?, addressCount=3 } | Complete wallet with bip44, bip49, bip84, bip86 accounts | Single call to generate or restore all 4 standards at once. |
| deriveBip85Mnemonic(rootOrXprv, options?) | { words=12\|18\|24, index=0, language, network } | { path, entropyHex, mnemonic } | m/83696968'/39'/lang'/words'/index'. |
| deriveBip85Wif(rootOrXprv, options?) | { index=0, network } | { path, privateKeyHex, wif } | m/83696968'/2'/index'. |
| deriveBip85Xprv(rootOrXprv, options?) | { index=0, network } | { path, xprv, xpub, fingerprint } | m/83696968'/32'/index'. |
| deriveBip85Hex(rootOrXprv, options?) | { bytes=16..64, index=0, network } | { path, bytes, hex } | m/83696968'/128169'/bytes'/index'. |

## Modules: src/keys.js, src/addresses.js & src/networks.js

*Key parsing, formatting, SLIP-0132 conversion, address derivation, Taproot scripts, and inspection.*

| Function | Parameters | Returns | Notes |
| --- | --- | --- | --- |
| getNetwork(name?) | "mainnet" \| "testnet" \| "signet" \| "regtest" | Network config object | Includes bech32 HRP, coinType, pubKeyHash, scriptHash, wif. |
| getSlip0132ByPrefix(prefix) | xpub..Vprv | { version, prefix, isPrivate, network, scriptType } | Full SLIP-0132 lookup. |
| generatePrivateKeyBytes(extraEntropy?) | extraEntropy?: string | Uint8Array(32) | CSPRNG strictly validated to 1 <= d < n. |
| isValidPrivateKey(privBytes) | Uint8Array(32) | boolean | Checks secp256k1 scalar bounds. |
| privateKeyToWif(priv, network?, compressed?) | compressed = true | string (WIF) | Encodes version byte + optional 0x01 compression suffix. |
| decodeWif(wifStr) | string | { privateKey, privateKeyHex, compressed, network } | Auto-detects mainnet/testnet and compression flag. |
| generateMiniPrivateKey(length?) | 22 \| 26 \| 30 | { miniKey, privateKey, privateKeyHex } | Valid Casascius mini key (SHA256(k+"?")[0] === 0). |
| parseMiniPrivateKey(miniKey) | string | Uint8Array(32) | Validates checksum and returns SHA-256(miniKey). |
| formatPrivateKeyDetails(priv, network?) | bytes \| hex \| WIF \| mini | { privateKey: {...}, publicKey: {...} } | Outputs hex, WIFs, decimal, binary, base64, compressed/uncompressed/x-only/tweaked pubkeys. |
| formatPublicKeyDetails(pubkey) | 32B x-only \| 33B \| 65B | Full pubkey metadata + Taproot tweak | Computes HASH160, SHA-256, fingerprint, TapTweak. |
| inspectExtendedKey(extKey) | xpub..Vprv | { prefix, versionHex, network, depth, parentFingerprint, chainCode, ... } | Base58Check decodes 78-byte BIP-32 payload. |
| convertExtendedKey(extKey, targetPrefix) | source key, target prefix | { sourcePrefix, targetPrefix, converted } | Preserves key material & chain code byte-for-byte. |
| deriveAddressFromPubkey(pub, type?, network?, opts?) | p2pkh \| p2pkh-uncompressed \| p2sh-p2wpkh \| p2wpkh \| p2tr \| p2pk | Address + scriptPubKey + ASM + descriptor | Includes BIP-380 checksum. |
| deriveAllAddressesFromPubkey(pub, network?) | pubkey, network | Object with all 6 address formats | P2PKH, uncompressed, P2SH-P2WPKH, P2WPKH, P2TR, P2PK. |
| deriveTaprootScriptAddress(tapscript, opts?) | bytes/hex, { internalPubkey?, network } | P2TR address + merkleRoot + controlBlock | Uses BIP-341 unspendable NUMS key by default. |
| inspectAddress(addr) | Bitcoin address string | { valid, network, type, encoding, witnessVersion, scriptPubKeyHex, ... } | Enforces BIP-350 Bech32 vs Bech32m rules. |
| isValidBitcoinAddress(addr, expectedNetwork?) | address, network? | boolean | Strict network-aware validity check. |

## Modules: src/multisig.js, src/psbt.js & src/signing.js

*M-of-N multisig vaults, BIP-174 PSBTs, fee estimation, BIP-137, Schnorr BIP-340, and ECDSA.*

| Function | Parameters | Returns | Notes |
| --- | --- | --- | --- |
| sortPubkeysBip67(pubkeys) | Uint8Array[] | Uint8Array[] | Lexicographical byte sorting per BIP-67. |
| buildMultiATapscript(m, xOnlyPubkeys) | m, 32B[] | Uint8Array (Tapscript) | <k1> OP_CHECKSIG <k2> OP_CHECKSIGADD ... <m> OP_NUMEQUAL. |
| createMultisigAddress(params) | { m, pubkeys, scriptType, network, sortKeys=true } | Address + redeem/witness/tapscript + descriptor | Supports p2sh, p2sh-p2wsh, p2wsh, p2tr-multi-a. |
| deriveMultisigFromXpubs(params) | { m, cosigners, scriptType, network, change, startIndex, count } | Descriptors + BSMS 1.0 + addresses[] | Watch-only coordinator derivation. |
| generateMultisigVault(options?) | { m=2, n=3, scriptType="p2wsh", network, words=24, addressCount=5 } | Vault + independent cosigners + BSMS + Coldcard config | Standard BIP-48/45 paths. |
| createPsbt(params) | { network, inputs[], outputs[] } | { psbtBase64, psbtHex, inputCount, outputCount } | Values use BigInt (bitcoinjs-lib v7). |
| inspectPsbt(psbtStr, network?) | Base64 or hex | Inputs, outputs, feeSats, partialSig counts | Read-only safe inspection. |
| signPsbt(psbtStr, privKey, opts?) | { network, inputIndices?, finalize=false } | { signedIndices, psbtBase64, txHex?, txid?, vsize? } | Auto-tweaks Taproot key-path signers. |
| combinePsbts(psbtStrings, network?) | string[] | { psbtBase64, psbtHex } | Merges partial signatures from independent cosigners. |
| finalizePsbt(psbtStr, network?) | Base64 or hex | { txid, txHex, vsize, weight, feeSats, feeRateSatPerVb } | Extracts broadcast-ready transaction. |
| estimateTransactionFee(opts?) | { inputs, outputs, inputType, outputType, feeRateSatPerVb, m, n } | { estimatedVBytes, estimatedFeeSats, estimatedFeeBtc } | Covers single-sig & M-of-N multisig types. |
| signBitcoinMessage(msg, priv, opts?) | { addressType="p2wpkh", network } | { signatureBase64, signatureHex, headerByte, address } | BIP-137 (headers 27..42). |
| verifyBitcoinMessage(msg, addr, sig, net?) | Base64 or hex sig | { valid, matchedMode, recoveredPubkeyHex } | Supports Core/Electrum header 31-34 compatibility. |
| signSchnorrMessage / verifySchnorrMessage | msg/hash, key, { isRawHash } | 64-byte Schnorr BIP-340 sig / { valid } | Fixed 64-byte non-malleable signature. |
| signEcdsaMessage / verifyEcdsaMessage | msg/hash, key, { isRawHash } | Compact 64B + DER / { valid } | Low-S normalized secp256k1 ECDSA. |

## Modules: src/backup-core.js, src/bip38.js, src/shamir.js, src/algorithms.js, src/qr-core.js & src/vanity.js

*Encrypted vaults, BIP-38, GF(256) Shamir shares, hashing primitives, QR/BIP-21, and vanity search.*

| Function | Parameters | Returns | Notes |
| --- | --- | --- | --- |
| encryptWalletBackup(wallet, password, opts?) | { N=32768, r=8, p=1, label } | { envelope, passwordStrength } | AES-256-GCM + scrypt + AAD + plaintext SHA-256. |
| decryptWalletBackup(envelope, password) | JSON string or object | { meta, wallet, integrityVerified: true } | Rejects wrong password or any metadata/ciphertext tamper. |
| createWatchOnlyExport(wallet) | HD / Electrum / Multisig / Single | Sanitized JSON object | Strips ALL mnemonics, seeds, WIFs, private keys, xprvs. |
| addressesToCsv(addresses, includeSecrets?) | includeSecrets = false | CSV string | RFC-4180 escaped export. |
| generatePaperWalletHtml(data) | address, secretValue?, mnemonic?, descriptor? | Standalone HTML string | Inline SVG QR codes, strict CSP, zero external URLs. |
| encryptBip38(priv, passphrase, opts?) | { compressed?, network } | { encrypted: "6P...", address, compressed } | scrypt(16384,8,8) + AES-256-ECB (0x0142). |
| decryptBip38(encrypted, passphrase, net?) | "6P...", passphrase | { privateKey, privateKeyHex, wif, address } | Constant-time address hash check. |
| splitSecret(secret, threshold, total, opts?) | 2 <= M <= N <= 255 | { shares: ["BSM1-..."], secretId } | GF(256) poly 0x11b with 8-hex SHA-256 checksum. |
| reconstructSecret(shares, opts?) | string[], { as: "utf8"\|"hex"\|"bytes" } | { secret, secretHex, sharesUsed } | Rejects insufficient, duplicate, mismatched, or corrupted shares. |
| runAlgorithm(algo, input, options?) | 19 named algorithms | Step-by-step output object | sha256, hash256, hash160, hmac-sha512, pbkdf2, tagged-hash, taproot-tweak, base58check, bech32/m, descriptor-checksum, secp256k1-info. |
| buildBip21Uri(addr, { amount?, label?, message? }) | address + optional fields | "bitcoin:..." URI | RFC-3986 encoded BIP-21 payment URI. |
| generateQrSvg / generateQrDataUrl / generateQrTerminal | text, options? | SVG / PNG Data URL / ASCII | Pure JS QR generation via qrcode. |
| validateVanityPattern(pattern, type, mode, case?) | pattern string | { valid, alphabet, expectedAttempts, difficultyLabel } | Rejects forbidden Base58/Bech32 chars. |
| generateVanityAddress(options) | { pattern, addressType, matchMode, maxAttempts } | { found, address, wif, attempts, ratePerSec } | Node worker_threads; chunked non-blocking in browser. |
