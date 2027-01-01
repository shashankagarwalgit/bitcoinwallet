/**
 * Encyclopedic Wiki data powering the in-app interactive Wiki / Documentation tab.
 * Documents every module, every exported function & method, key formats, address types,
 * Electrum vs BIP-39 future-proofing, CLI commands, security, and official test vectors.
 */

export const WIKI_CATEGORIES = [
  { id: 'overview', label: 'Overview & Future-Proof' },
  { id: 'keys', label: 'Keys & Formats' },
  { id: 'addresses', label: 'Address Types' },
  { id: 'seeds', label: 'BIP-39 & Electrum Seeds' },
  { id: 'api', label: 'Complete Function Reference' },
  { id: 'multisig', label: 'Multisig, PSBT & Signing' },
  { id: 'backup', label: 'Backups, BIP-38 & Shamir' },
  { id: 'algorithms', label: 'Algorithms & Curves' },
  { id: 'cli', label: 'CLI Reference' },
  { id: 'vectors', label: 'Security & Test Vectors' },
];

export const WIKI_SECTIONS = [
  {
    id: 'why-electrum-warns',
    category: 'overview',
    title: 'Why Electrum Warns About BIP-39 — And How This App Is Future-Proof',
    summary: 'Understanding Electrum versioned seeds vs BIP-39 vs BIP-380 Output Descriptors vs Taproot.',
    paragraphs: [
      'When you import a BIP-39 seed phrase into Electrum (by checking "BIP39 seed"), Electrum displays a warning stating that BIP-39 seeds are discouraged and may not be supported in future versions. This is NOT because your BIP-39 seed is mathematically insecure — it is because Electrum uses a different Seed Version System.',
      'BIP-39 embeds a SHA-256 checksum tightly coupled to a fixed 2048-word list and contains NO version number. Given 12 or 24 BIP-39 words alone, a wallet cannot tell whether funds live on Legacy (BIP-44), Nested SegWit (BIP-49), Native SegWit (BIP-84), or Taproot (BIP-86) paths.',
      'BTC Wallet Lab solves this permanently by supporting ALL THREE pillars of future-proof Bitcoin self-custody: (1) Native Electrum v2+ versioned seeds (prefix "100" SegWit & "01" Standard) with zero warnings in Electrum, (2) Universal BIP-39 seeds for hardware wallets (Trezor, Ledger, Coldcard, BitBox, Sparrow, Nunchuk), and (3) BIP-380 Output Descriptors with 8-character checksums that eliminate path/script ambiguity forever.',
    ],
    table: {
      headers: ['Standard', 'Electrum Warning?', 'Checksum / Prefix', 'PBKDF2 Salt', 'Derivation Path', 'Best Used For'],
      rows: [
        ['Electrum v2+ SegWit', 'No (native default)', 'HMAC-SHA512 "Seed version" starts with "100"', '"electrum" + passphrase', "m/0'/0/i & m/0'/1/i", 'Warning-free Electrum restores'],
        ['Electrum v2+ Standard', 'No (native default)', 'HMAC-SHA512 "Seed version" starts with "01"', '"electrum" + passphrase', 'm/0/i & m/1/i', 'Legacy Electrum P2PKH wallets'],
        ['BIP-39 + BIP-44/49/84/86', 'Yes ("may be dropped")', 'SHA-256 checksum bits in final word', '"mnemonic" + passphrase', "m/{44,49,84,86}'/coin'/acct'/chain/i", 'Hardware wallets & universal portability'],
        ['BIP-380 Output Descriptors', 'Watch-only standard', '8-char BCH checksum (#xxxxxxxx)', 'N/A', 'Explicitly embedded [fp/path]xpub', 'Permanent, unambiguous multisig/single-sig backups'],
      ],
    },
    code: `import { buildFutureProofRecoveryKit } from './src/index.js';

const kit = buildFutureProofRecoveryKit({ network: 'mainnet', addressCount: 3 });
console.log('Electrum (100) seed:', kit.electrum.mnemonic);
console.log('BIP-39 (24w) seed:  ', kit.bip39.mnemonic);
console.log('BIP-84 descriptor:  ', kit.descriptors.bip84Receive);
console.log('BIP-86 descriptor:  ', kit.descriptors.bip86Receive);`,
  },
  {
    id: 'architecture',
    category: 'overview',
    title: 'Client-Side & Air-Gapped Architecture',
    summary: 'How the exact same pure-JS @noble cryptographic core powers Node.js, CLI, and GitHub Pages.',
    paragraphs: [
      'All core cryptography uses audited pure JavaScript libraries: @bitcoinerlab/secp256k1 (@noble/curves), bitcoinjs-lib v7, bip32 v5, ecpair v3, @scure/bip39, @noble/hashes v2 (SHA-256, SHA-512, RIPEMD-160, HMAC, PBKDF2, scrypt), and @noble/ciphers v2 (AES-256-GCM, AES-256-ECB).',
      'On GitHub Pages, 100% of key generation, derivation, encryption, signing, and QR rendering executes directly inside your browser via Web Crypto (crypto.getRandomValues). Zero network requests are ever made and zero private keys ever leave your device.',
      'For maximum cold-storage security, you can also run locally via `npm run web` (bound strictly to 127.0.0.1 with strict CSP + per-session CSRF token) or from the terminal via `node bin/btc-wallet.js` on an air-gapped machine.',
    ],
  },
  {
    id: 'post-quantum-note',
    category: 'overview',
    title: 'Long-Term & Post-Quantum Readiness',
    summary: 'Practical self-custody habits that protect funds across decades of Bitcoin upgrades.',
    bullets: [
      'Never reuse addresses: P2PKH and P2WPKH addresses hide your raw public key behind HASH160 until you spend from them. Fresh addresses minimize quantum key exposure.',
      'Prefer BIP-380 Output Descriptors over memorizing derivation paths: Bitcoin Core v23+, Sparrow, Coldcard, Liana, and Nunchuk all support descriptor-based recovery.',
      'Know the Taproot tradeoff: Taproot (P2TR bc1p...) reveals the tweaked x-only public key directly in the output scriptPubKey, gaining Schnorr efficiency, smaller fees, and Tapscript flexibility (multi_a, timelocks, Miniscript) while trading away the pre-spend hash shield.',
      'Watch emerging proposals such as BIP-360 (Pay-to-Quantum-Resistant-Hash) if/when Bitcoin adopts post-quantum signature opcodes in future soft forks.',
    ],
  },
  {
    id: 'private-key-formats',
    category: 'keys',
    title: 'Private Key Formats Explained',
    summary: 'Every scalar and serialized private key representation supported by src/keys.js and src/bip38.js.',
    table: {
      headers: ['Format', 'Prefix / Length', 'Compression Flag', 'Description & Usage'],
      rows: [
        ['Raw Scalar (Hex)', '64 hex chars (32 bytes)', 'Implicit', '256-bit integer d satisfying 1 <= d < n (secp256k1 order). Core mathematical secret.'],
        ['Decimal (BigInt)', '1–78 decimal digits', 'Implicit', 'Base-10 representation of scalar d. Useful for auditing range [1, n-1].'],
        ['Binary (Bitstring)', '256 chars of 0/1', 'Implicit', 'Exact 256-bit binary encoding for physical coin-flip inspection.'],
        ['Base64', '44 chars', 'Implicit', 'Compact binary-to-text representation of raw 32-byte key.'],
        ['WIF Compressed', 'K or L (mainnet) / c (test), 52 chars', '0x01 suffix byte', 'Base58Check(version || priv || 0x01). Standard modern import format for P2PKH/SegWit/Taproot.'],
        ['WIF Uncompressed', '5 (mainnet) / 9 (test), 51 chars', 'None', 'Legacy pre-2012 format generating 65-byte uncompressed pubkeys. Larger tx fees; deprecated.'],
        ['Mini Private Key', 'Starts with "S", 22/26/30 chars', 'Compressed', 'Casascius physical-coin format. Valid iff SHA-256(key + "?")[0] == 0x00; priv = SHA-256(key).'],
        ['BIP-38 Encrypted', 'Starts with "6P", 58 chars', 'Flag 0xE0 / 0xC0', 'Passphrase-encrypted WIF via scrypt (N=16384, r=8, p=8) + AES-256-ECB (0x0142 mode).'],
      ],
    },
  },
  {
    id: 'public-key-formats',
    category: 'keys',
    title: 'Public Key & Extended Key Formats (SLIP-0132)',
    summary: 'Compressed, uncompressed, x-only, Taproot tweaked keys, and xprv/yprv/zprv/Yprv/Zprv hierarchies.',
    table: {
      headers: ['Format', 'Size / Prefix', 'Usage'],
      rows: [
        ['Compressed Public Key', '33 bytes (02... even y, 03... odd y)', 'Standard ECDSA key used in P2PKH, P2SH-P2WPKH, P2WPKH, P2WSH multisig.'],
        ['Uncompressed Public Key', '65 bytes (04 || x || y)', 'Legacy SEC 1 encoding. Wastes 32 bytes per input; avoid for new wallets.'],
        ['X-Only Public Key (BIP-340)', '32 bytes (no prefix)', 'Used in Schnorr BIP-340 and Taproot internal key P (assumes even y coordinate).'],
        ['Taproot Tweaked Key (Q)', '32 bytes + parity bit', 'Q = P + TaggedHash("TapTweak", P || merkleRoot) * G. Committed directly in bc1p... outputs.'],
        ['xpub / xprv (0x0488B21E / ADE4)', '111 Base58Check chars', 'BIP-32 root & BIP-44 Legacy account keys (testnet: tpub / tprv).'],
        ['ypub / yprv (0x049D7CB2 / 7878)', 'SLIP-0132', 'BIP-49 Nested SegWit P2SH-P2WPKH account keys (testnet: upub / uprv).'],
        ['zpub / zprv (0x04B24746 / 430C)', 'SLIP-0132', 'BIP-84 Native SegWit P2WPKH & Electrum SegWit account keys (testnet: vpub / vprv).'],
        ['Ypub / Yprv (0x0295B43F / B005)', 'SLIP-0132', 'BIP-48 Multisig P2SH-P2WSH account keys (testnet: Upub / Uprv).'],
        ['Zpub / Zprv (0x02AA7ED3 / 7A99)', 'SLIP-0132', 'BIP-48 Multisig P2WSH account keys (testnet: Vpub / Vprv).'],
        ['Key Fingerprint', '4 bytes (8 hex chars)', 'First 4 bytes of HASH160(compressedPubkey). Identifies keys in BIP-32/380 descriptors & PSBTs.'],
      ],
    },
  },
  {
    id: 'address-types-table',
    category: 'addresses',
    title: 'All Bitcoin Address Types Compared',
    summary: 'Exact encoding, prefix, scriptPubKey template, descriptor syntax, and typical spend weight.',
    table: {
      headers: ['Type', 'Mainnet / Testnet Prefix', 'Encoding', 'Standard Path', 'scriptPubKey ASM', 'Spend Size', 'Fee vs Legacy'],
      rows: [
        ['P2PK', 'None (raw script)', 'Raw Script', 'N/A (Satoshi-era)', '<pubkey> OP_CHECKSIG', '~114 vB', 'Special'],
        ['P2PKH (Legacy)', '1... / m..., n...', 'Base58Check (0x00 / 0x6F)', "m/44'/coin'/0'/chain/i", 'OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG', '148 vB', '100% (baseline)'],
        ['P2PKH Uncompressed', '1... / m..., n...', 'Base58Check', 'Pre-BIP-44', 'Same (65B pubkey in sig)', '~180 vB', '~122% (avoid)'],
        ['P2SH-P2WPKH', '3... / 2...', 'Base58Check (0x05 / 0xC4)', "m/49'/coin'/0'/chain/i", 'OP_HASH160 <20B> OP_EQUAL', '91 vB', '~61%'],
        ['P2WPKH (Native SegWit)', 'bc1q... / tb1q... (42 chars)', 'Bech32 (BIP-173, v0)', "m/84'/coin'/0'/chain/i", 'OP_0 <20B hash160>', '68 vB', '~46%'],
        ['P2WSH (SegWit Script)', 'bc1q... / tb1q... (62 chars)', 'Bech32 (BIP-173, v0)', "m/48'/coin'/0'/2'", 'OP_0 <32B sha256(script)>', 'Varies (multisig)', 'Much lower than P2SH'],
        ['P2TR (Taproot)', 'bc1p... / tb1p... (62 chars)', 'Bech32m (BIP-350, v1)', "m/86'/coin'/0'/chain/i", 'OP_1 <32B tweaked xOnly>', '57.5 vB', '~39% (lowest)'],
        ['P2TR multi_a (Tapscript)', 'bc1p... / tb1p... (62 chars)', 'Bech32m (BIP-350, v1)', "m/48'/coin'/0'/3' (custom)", 'OP_1 <32B output key>', 'Depends on M-of-N', 'Best privacy/scaling'],
      ],
    },
    paragraphs: [
      'Per BIP-350, Witness v0 addresses (P2WPKH, P2WSH) MUST use Bech32 checksum constant 1, while Witness v1–v16 addresses (Taproot P2TR) MUST use Bech32m checksum constant 0x2bc830a3. `inspectAddress()` strictly enforces this rule and rejects mismatched encodings.',
      'Bech32/Bech32m addresses are strictly case-insensitive when normalized (all lowercase OR all uppercase; mixed-case is invalid) and forbid characters `1`, `b`, `i`, `o` in the data portion. Base58Check forbids `0`, `O`, `I`, `l`.',
    ],
  },
  {
    id: 'electrum-spec',
    category: 'seeds',
    title: 'Electrum v2+ Versioned Seed Mechanics',
    summary: 'Exact HMAC prefix verification, base-2048 encoding, PBKDF2 salt, and step-by-step restore guide.',
    paragraphs: [
      'Electrum generates entropy of 132 bits (12 words) or 264 bits (24 words) encoded in LSBF base-2048 using the English 2048-word dictionary. It increments a nonce until HMAC-SHA512("Seed version", normalizedPhrase) starts with the required hex version prefix:',
    ],
    bullets: [
      '`01` — Standard Legacy Wallet (P2PKH `1...`, derivation `m/0/i` receive, `m/1/i` change, `xprv`/`xpub`).',
      '`100` — Native SegWit Wallet (P2WPKH `bc1q...`, derivation `m/0\'/0/i` receive, `m/0\'/1/i` change, `zprv`/`zpub`).',
      '`101` — TrustedCoin 2FA Legacy (detected by `detectElectrumSeedType()`).',
      '`102` — TrustedCoin 2FA SegWit (detected by `detectElectrumSeedType()`).',
      'To avoid cross-standard confusion, `generateElectrumSeed()` skips any candidate that accidentally passes BIP-39 checksum validation (mirroring `spesmilo/electrum` `make_seed()`).',
      'Seed stretching uses PBKDF2-HMAC-SHA512 with 2048 iterations and salt `"electrum" + normalize(passphrase)` — DIFFERENT from BIP-39 which uses `"mnemonic" + passphrase`.',
    ],
    code: `// Restoring in Electrum Desktop/Mobile with ZERO warnings:
// 1. File -> New/Restore -> Standard Wallet
// 2. "I already have a seed"
// 3. Paste your prefix-100 Electrum phrase (DO NOT check BIP39!)
// 4. Confirm the first bc1q... address matches receiveAddresses[0].address`,
  },
  {
    id: 'bip39-and-bip85',
    category: 'seeds',
    title: 'BIP-39 Multi-Language & BIP-85 Child Entropy',
    summary: 'All 10 official wordlists, typo suggestions, physical dice/coin entropy, and deterministic child seeds.',
    paragraphs: [
      'BIP-39 supports 12, 15, 18, 21, or 24 words (128, 160, 192, 224, or 256 bits of entropy) across English, Spanish, French, Italian, Japanese, Korean, Czech, Portuguese, Simplified Chinese, and Traditional Chinese. Physical dice rolls (1-6) and coin flips (H/T/0/1) are hashed with SHA-256 (Coldcard-compatible) and warn if entropy falls below target bits.',
      'BIP-85 derives independent, deterministic child secrets from a single master BIP-32 root xprv so you only back up one master seed: BIP-39 child mnemonics (`m/83696968\'/39\'/lang\'/words\'/index\'`), WIF keys (`m/83696968\'/2\'/index\'`), XPRVs (`m/83696968\'/32\'/index\'`), and raw hex (`m/83696968\'/128169\'/bytes\'/index\'`).',
    ],
  },
  // COMPLETE API REFERENCE
  {
    id: 'api-electrum',
    category: 'api',
    title: 'Module: src/electrum.js (Future-Proof Seeds)',
    summary: 'Native Electrum v2+ versioned seed generation, detection, wallet derivation, and Recovery Kit.',
    table: {
      headers: ['Function', 'Parameters', 'Returns', 'Notes'],
      rows: [
        ['normalizeElectrumText(text)', 'text: string', 'string', 'NFKD, lowercase, collapse whitespace runs to ASCII space.'],
        ['electrumEncodeBigInt(num, wordlist?)', 'num: bigint, wordlist?: string[]', 'string', 'LSBF base-2048 encoding matching Electrum mnemonic_encode().'],
        ['electrumDecodeToBigInt(mnemonic, wordlist?)', 'mnemonic: string', 'bigint', 'Inverse of electrumEncodeBigInt().'],
        ['computeElectrumVersionHash(mnemonic)', 'mnemonic: string', 'string (hex)', 'HMAC-SHA512(key="Seed version", data=normalized).'],
        ['isElectrumNewSeed(mnemonic, prefix?)', 'prefix = "01"', 'boolean', 'Checks whether HMAC version hash starts with prefix.'],
        ['detectElectrumSeedType(mnemonic)', 'mnemonic: string', '{ validElectrum, seedType, seedPrefix, electrumWarning, ... }', 'Detects 100/101/102/01, bip39-only (with warning), or invalid.'],
        ['electrumMnemonicToSeed(mnemonic, passphrase?)', 'passphrase = ""', '{ seed, seedHex, saltUsed }', 'PBKDF2-HMAC-SHA512 with salt "electrum" + passphrase (2048 rounds).'],
        ['generateElectrumSeed(options?)', '{ seedType="segwit", words=12, extraEntropy? }', '{ mnemonic, seedPrefix, nonceAttempts, alsoValidBip39Checksum: false }', 'Skips BIP-39 checksum collisions like Electrum make_seed().'],
        ['generateElectrumWallet(options?)', '{ seedType, words, mnemonic?, passphrase?, network, addressCount }', 'Full wallet + zpub/xpub + descriptors + guide', 'Supports restore & fresh generation across mainnet/testnet/signet/regtest.'],
        ['buildFutureProofRecoveryKit(options?)', '{ network, passphrase, electrumWords=12, bip39Words=24, addressCount=3 }', '{ electrum, bip39, descriptors, futureProofChecklist }', 'Combined Electrum + BIP-39 + BIP-380 recovery bundle.'],
        ['getFutureProofComparison()', 'none', '{ whyElectrumWarnsAboutBip39, standards[] }', 'Structured comparison matrix.'],
      ],
    },
  },
  {
    id: 'api-mnemonic-hd',
    category: 'api',
    title: 'Modules: src/mnemonic.js, src/hd.js & src/bip85.js',
    summary: 'BIP-39 phrases, BIP-32/44/49/84/86 accounts, watch-only xpub derivation, and BIP-85 child entropy.',
    table: {
      headers: ['Function', 'Parameters', 'Returns', 'Notes'],
      rows: [
        ['listLanguages()', 'none', 'string[]', 'All 10 official BIP-39 language names.'],
        ['getWordlist(language?)', 'language = "english"', 'string[] (2048 words)', 'Supports ISO aliases (en, es, fr, ja, ko, zh-cn, etc.).'],
        ['generateMnemonicPhrase(options?)', '{ words=24, language, extraEntropy?, physicalInput?, physicalMode? }', '{ mnemonic, words, strengthBits, checksumBinary, entropyHex, source }', 'OS CSPRNG + optional user mix OR deterministic dice/coin/hex.'],
        ['entropyHexToMnemonic(entropyInput, language?)', '16|20|24|28|32 bytes or hex', '{ mnemonic, strengthBits, entropyHex }', 'Direct BIP-39 encoding (used by official vectors).'],
        ['validateMnemonicDetailed(mnemonic, language?)', 'language = "auto"', '{ valid, language, invalidWords[{index,word,suggestions}], entropyHex }', 'Levenshtein typo suggestions on invalid words.'],
        ['mnemonicToSeedData(mnemonic, passphrase?, language?)', 'passphrase = ""', '{ seed: Uint8Array, seedHex, language, hasPassphrase }', 'PBKDF2-HMAC-SHA512("mnemonic" + passphrase, 2048).'],
        ['createRootNode(input)', '{ mnemonic? | seed?, passphrase?, network="mainnet" }', '{ root, seedHex, masterFingerprint, xprv, xpub }', 'Creates BIP-32 master key node.'],
        ['deriveAccount(rootInfo, options?)', '{ standard="bip84", account=0, change=0, startIndex=0, count=5, customPath? }', 'Account + SLIP-0132 pub/prv + descriptors + addresses[]', 'Supports bip44, bip49, bip84, bip86.'],
        ['derivePath(rootInfo, path, addressType?)', 'path e.g. "m/84\'/0\'/0\'/0/0"', '{ path, depth, parentFingerprint, fingerprint, xprv, xpub, address, wif }', 'Handles arbitrary hardened/normal BIP-32 paths.'],
        ['deriveWatchOnlyFromXpub(extPubKey, options?)', 'xpub/ypub/zpub/tpub/upub/vpub', '{ watchOnly: true, addressType, addresses[] }', 'Zero private keys touched; infers script type from prefix.'],
        ['generateFullHDWallet(options?)', '{ words=24, language, passphrase, network, mnemonic?, addressCount=3 }', 'Complete wallet with bip44, bip49, bip84, bip86 accounts', 'Single call to generate or restore all 4 standards at once.'],
        ['deriveBip85Mnemonic(rootOrXprv, options?)', '{ words=12|18|24, index=0, language, network }', '{ path, entropyHex, mnemonic }', "m/83696968'/39'/lang'/words'/index'."],
        ['deriveBip85Wif(rootOrXprv, options?)', '{ index=0, network }', '{ path, privateKeyHex, wif }', "m/83696968'/2'/index'."],
        ['deriveBip85Xprv(rootOrXprv, options?)', '{ index=0, network }', '{ path, xprv, xpub, fingerprint }', "m/83696968'/32'/index'."],
        ['deriveBip85Hex(rootOrXprv, options?)', '{ bytes=16..64, index=0, network }', '{ path, bytes, hex }', "m/83696968'/128169'/bytes'/index'."],
      ],
    },
  },
  {
    id: 'api-keys-addresses',
    category: 'api',
    title: 'Modules: src/keys.js, src/addresses.js & src/networks.js',
    summary: 'Key parsing, formatting, SLIP-0132 conversion, address derivation, Taproot scripts, and inspection.',
    table: {
      headers: ['Function', 'Parameters', 'Returns', 'Notes'],
      rows: [
        ['getNetwork(name?)', '"mainnet" | "testnet" | "signet" | "regtest"', 'Network config object', 'Includes bech32 HRP, coinType, pubKeyHash, scriptHash, wif.'],
        ['getSlip0132ByPrefix(prefix)', 'xpub..Vprv', '{ version, prefix, isPrivate, network, scriptType }', 'Full SLIP-0132 lookup.'],
        ['generatePrivateKeyBytes(extraEntropy?)', 'extraEntropy?: string', 'Uint8Array(32)', 'CSPRNG strictly validated to 1 <= d < n.'],
        ['isValidPrivateKey(privBytes)', 'Uint8Array(32)', 'boolean', 'Checks secp256k1 scalar bounds.'],
        ['privateKeyToWif(priv, network?, compressed?)', 'compressed = true', 'string (WIF)', 'Encodes version byte + optional 0x01 compression suffix.'],
        ['decodeWif(wifStr)', 'string', '{ privateKey, privateKeyHex, compressed, network }', 'Auto-detects mainnet/testnet and compression flag.'],
        ['generateMiniPrivateKey(length?)', '22 | 26 | 30', '{ miniKey, privateKey, privateKeyHex }', 'Valid Casascius mini key (SHA256(k+"?")[0] === 0).'],
        ['parseMiniPrivateKey(miniKey)', 'string', 'Uint8Array(32)', 'Validates checksum and returns SHA-256(miniKey).'],
        ['formatPrivateKeyDetails(priv, network?)', 'bytes | hex | WIF | mini', '{ privateKey: {...}, publicKey: {...} }', 'Outputs hex, WIFs, decimal, binary, base64, compressed/uncompressed/x-only/tweaked pubkeys.'],
        ['formatPublicKeyDetails(pubkey)', '32B x-only | 33B | 65B', 'Full pubkey metadata + Taproot tweak', 'Computes HASH160, SHA-256, fingerprint, TapTweak.'],
        ['inspectExtendedKey(extKey)', 'xpub..Vprv', '{ prefix, versionHex, network, depth, parentFingerprint, chainCode, ... }', 'Base58Check decodes 78-byte BIP-32 payload.'],
        ['convertExtendedKey(extKey, targetPrefix)', 'source key, target prefix', '{ sourcePrefix, targetPrefix, converted }', 'Preserves key material & chain code byte-for-byte.'],
        ['deriveAddressFromPubkey(pub, type?, network?, opts?)', 'p2pkh | p2pkh-uncompressed | p2sh-p2wpkh | p2wpkh | p2tr | p2pk', 'Address + scriptPubKey + ASM + descriptor', 'Includes BIP-380 checksum.'],
        ['deriveAllAddressesFromPubkey(pub, network?)', 'pubkey, network', 'Object with all 6 address formats', 'P2PKH, uncompressed, P2SH-P2WPKH, P2WPKH, P2TR, P2PK.'],
        ['deriveTaprootScriptAddress(tapscript, opts?)', 'bytes/hex, { internalPubkey?, network }', 'P2TR address + merkleRoot + controlBlock', 'Uses BIP-341 unspendable NUMS key by default.'],
        ['inspectAddress(addr)', 'Bitcoin address string', '{ valid, network, type, encoding, witnessVersion, scriptPubKeyHex, ... }', 'Enforces BIP-350 Bech32 vs Bech32m rules.'],
        ['isValidBitcoinAddress(addr, expectedNetwork?)', 'address, network?', 'boolean', 'Strict network-aware validity check.'],
      ],
    },
  },
  {
    id: 'api-multisig-psbt-signing',
    category: 'api',
    title: 'Modules: src/multisig.js, src/psbt.js & src/signing.js',
    summary: 'M-of-N multisig vaults, BIP-174 PSBTs, fee estimation, BIP-137, Schnorr BIP-340, and ECDSA.',
    table: {
      headers: ['Function', 'Parameters', 'Returns', 'Notes'],
      rows: [
        ['sortPubkeysBip67(pubkeys)', 'Uint8Array[]', 'Uint8Array[]', 'Lexicographical byte sorting per BIP-67.'],
        ['buildMultiATapscript(m, xOnlyPubkeys)', 'm, 32B[]', 'Uint8Array (Tapscript)', '<k1> OP_CHECKSIG <k2> OP_CHECKSIGADD ... <m> OP_NUMEQUAL.'],
        ['createMultisigAddress(params)', '{ m, pubkeys, scriptType, network, sortKeys=true }', 'Address + redeem/witness/tapscript + descriptor', 'Supports p2sh, p2sh-p2wsh, p2wsh, p2tr-multi-a.'],
        ['deriveMultisigFromXpubs(params)', '{ m, cosigners, scriptType, network, change, startIndex, count }', 'Descriptors + BSMS 1.0 + addresses[]', 'Watch-only coordinator derivation.'],
        ['generateMultisigVault(options?)', '{ m=2, n=3, scriptType="p2wsh", network, words=24, addressCount=5 }', 'Vault + independent cosigners + BSMS + Coldcard config', 'Standard BIP-48/45 paths.'],
        ['createPsbt(params)', '{ network, inputs[], outputs[] }', '{ psbtBase64, psbtHex, inputCount, outputCount }', 'Values use BigInt (bitcoinjs-lib v7).'],
        ['inspectPsbt(psbtStr, network?)', 'Base64 or hex', 'Inputs, outputs, feeSats, partialSig counts', 'Read-only safe inspection.'],
        ['signPsbt(psbtStr, privKey, opts?)', '{ network, inputIndices?, finalize=false }', '{ signedIndices, psbtBase64, txHex?, txid?, vsize? }', 'Auto-tweaks Taproot key-path signers.'],
        ['combinePsbts(psbtStrings, network?)', 'string[]', '{ psbtBase64, psbtHex }', 'Merges partial signatures from independent cosigners.'],
        ['finalizePsbt(psbtStr, network?)', 'Base64 or hex', '{ txid, txHex, vsize, weight, feeSats, feeRateSatPerVb }', 'Extracts broadcast-ready transaction.'],
        ['estimateTransactionFee(opts?)', '{ inputs, outputs, inputType, outputType, feeRateSatPerVb, m, n }', '{ estimatedVBytes, estimatedFeeSats, estimatedFeeBtc }', 'Covers single-sig & M-of-N multisig types.'],
        ['signBitcoinMessage(msg, priv, opts?)', '{ addressType="p2wpkh", network }', '{ signatureBase64, signatureHex, headerByte, address }', 'BIP-137 (headers 27..42).'],
        ['verifyBitcoinMessage(msg, addr, sig, net?)', 'Base64 or hex sig', '{ valid, matchedMode, recoveredPubkeyHex }', 'Supports Core/Electrum header 31-34 compatibility.'],
        ['signSchnorrMessage / verifySchnorrMessage', 'msg/hash, key, { isRawHash }', '64-byte Schnorr BIP-340 sig / { valid }', 'Fixed 64-byte non-malleable signature.'],
        ['signEcdsaMessage / verifyEcdsaMessage', 'msg/hash, key, { isRawHash }', 'Compact 64B + DER / { valid }', 'Low-S normalized secp256k1 ECDSA.'],
      ],
    },
  },
  {
    id: 'api-backup-crypto-tools',
    category: 'api',
    title: 'Modules: src/backup-core.js, src/bip38.js, src/shamir.js, src/algorithms.js, src/qr-core.js & src/vanity.js',
    summary: 'Encrypted vaults, BIP-38, GF(256) Shamir shares, hashing primitives, QR/BIP-21, and vanity search.',
    table: {
      headers: ['Function', 'Parameters', 'Returns', 'Notes'],
      rows: [
        ['encryptWalletBackup(wallet, password, opts?)', '{ N=32768, r=8, p=1, label }', '{ envelope, passwordStrength }', 'AES-256-GCM + scrypt + AAD + plaintext SHA-256.'],
        ['decryptWalletBackup(envelope, password)', 'JSON string or object', '{ meta, wallet, integrityVerified: true }', 'Rejects wrong password or any metadata/ciphertext tamper.'],
        ['createWatchOnlyExport(wallet)', 'HD / Electrum / Multisig / Single', 'Sanitized JSON object', 'Strips ALL mnemonics, seeds, WIFs, private keys, xprvs.'],
        ['addressesToCsv(addresses, includeSecrets?)', 'includeSecrets = false', 'CSV string', 'RFC-4180 escaped export.'],
        ['generatePaperWalletHtml(data)', 'address, secretValue?, mnemonic?, descriptor?', 'Standalone HTML string', 'Inline SVG QR codes, strict CSP, zero external URLs.'],
        ['encryptBip38(priv, passphrase, opts?)', '{ compressed?, network }', '{ encrypted: "6P...", address, compressed }', 'scrypt(16384,8,8) + AES-256-ECB (0x0142).'],
        ['decryptBip38(encrypted, passphrase, net?)', '"6P...", passphrase', '{ privateKey, privateKeyHex, wif, address }', 'Constant-time address hash check.'],
        ['splitSecret(secret, threshold, total, opts?)', '2 <= M <= N <= 255', '{ shares: ["BSM1-..."], secretId }', 'GF(256) poly 0x11b with 8-hex SHA-256 checksum.'],
        ['reconstructSecret(shares, opts?)', 'string[], { as: "utf8"|"hex"|"bytes" }', '{ secret, secretHex, sharesUsed }', 'Rejects insufficient, duplicate, mismatched, or corrupted shares.'],
        ['runAlgorithm(algo, input, options?)', '19 named algorithms', 'Step-by-step output object', 'sha256, hash256, hash160, hmac-sha512, pbkdf2, tagged-hash, taproot-tweak, base58check, bech32/m, descriptor-checksum, secp256k1-info.'],
        ['buildBip21Uri(addr, { amount?, label?, message? })', 'address + optional fields', '"bitcoin:..." URI', 'RFC-3986 encoded BIP-21 payment URI.'],
        ['generateQrSvg / generateQrDataUrl / generateQrTerminal', 'text, options?', 'SVG / PNG Data URL / ASCII', 'Pure JS QR generation via qrcode.'],
        ['validateVanityPattern(pattern, type, mode, case?)', 'pattern string', '{ valid, alphabet, expectedAttempts, difficultyLabel }', 'Rejects forbidden Base58/Bech32 chars.'],
        ['generateVanityAddress(options)', '{ pattern, addressType, matchMode, maxAttempts }', '{ found, address, wif, attempts, ratePerSec }', 'Node worker_threads; chunked non-blocking in browser.'],
      ],
    },
  },
  {
    id: 'multisig-psbt-guide',
    category: 'multisig',
    title: 'Multisig, BIP-67, BSMS 1.0 & Tapscript multi_a',
    summary: 'How M-of-N vaults work across P2SH, P2SH-P2WSH, P2WSH, and P2TR multi_a.',
    paragraphs: [
      'Multisig requires M-of-N independent keys to authorize a spend (e.g., 2-of-3 eliminates single points of failure while allowing loss of 1 backup). Always back up ALL N extended public keys (or the BIP-380 output descriptor / BSMS 1.0 configuration) alongside each cosigner seed — losing even one cosigner xpub prevents reconstructing addresses even if you hold M seeds!',
      'BIP-67 sorts cosigner public keys lexicographically so every coordinator produces the exact same deposit address regardless of input order. Note: `p2tr-multi-a` implements non-interactive BIP-342 `OP_CHECKSIGADD` Tapscript script-path multisig with the BIP-341 unspendable NUMS internal key (distinct from interactive MuSig2 key aggregation).',
    ],
  },
  {
    id: 'backup-security-guide',
    category: 'backup',
    title: 'Backup Formats: Vault AES-256-GCM vs BIP-38 vs Shamir GF(256)',
    summary: 'Choosing the right defense-in-depth backup layer for cold storage.',
    bullets: [
      'Encrypted Vault (`.btcwallet.json`): Uses `scrypt` (N=32768, r=8, p=1) + `AES-256-GCM` with 32-byte random salt, 12-byte IV, authenticated AAD metadata binding, and SHA-256 plaintext verification. Safe for multi-copy redundant digital backups when paired with a high-entropy passphrase.',
      'BIP-38 (`6P...`): Industry standard for encrypting a single private key onto a paper wallet. Note: This repo implements non-EC-multiplied (`0x0142`) keys only.',
      'Shamir Secret Sharing (GF(256)): Splits any seed/WIF into N checksummed `BSM1` shares requiring any M to reconstruct. Distinct from SLIP-0039 — save the reconstruction rules/tool alongside shares!',
      'Paper Wallet HTML: Self-contained single HTML file with inline SVG QR codes and `Content-Security-Policy: default-src \'none\'` — zero network assets.',
    ],
  },
  {
    id: 'algorithms-overview',
    category: 'algorithms',
    title: 'secp256k1 & Bitcoin Hash/Signature Algorithms',
    summary: 'Domain parameters and ECDSA vs Schnorr BIP-340 comparison.',
    table: {
      headers: ['Property', 'ECDSA (Legacy / SegWit v0)', 'Schnorr (BIP-340 / Taproot v1)'],
      rows: [
        ['Curve', 'secp256k1: y² = x³ + 7 (mod p)', 'secp256k1: y² = x³ + 7 (mod p)'],
        ['Public Key Size', '33 bytes (compressed)', '32 bytes (x-only, even Y)'],
        ['Signature Size', '70–72 bytes (DER) / 64B compact', 'Fixed 64 bytes'],
        ['Malleability', 'Fixed via BIP-62 low-S + SegWit', 'Non-malleable by design'],
        ['Batch Verification', 'No', 'Yes'],
        ['Linear Key Aggregation', 'No', 'Yes (enables MuSig2)'],
      ],
    },
  },
  {
    id: 'cli-reference',
    category: 'cli',
    title: 'Complete CLI Command Reference',
    summary: 'Every subcommand available in bin/btc-wallet.js.',
    code: `# Interactive Menu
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
node bin/btc-wallet.js serve -p 3847`,
  },
  {
    id: 'vectors-and-security',
    category: 'vectors',
    title: 'Verified Official Test Vectors & Security Checklist',
    summary: 'All 27 automated unit tests pass against official Bitcoin and Electrum specifications.',
    table: {
      headers: ['Standard', 'Verified Vector / Check'],
      rows: [
        ['BIP-39', 'Zero 128-bit entropy -> "abandon ... about", passphrase "TREZOR" -> exact 512-bit seed.'],
        ['BIP-32', 'Official Vector 1: m, m/0\', m/0\'/1, m/0\'/1/2\'/2/1000000000 xprv/xpub match.'],
        ['BIP-44/49/84/86', 'abandon...about -> 1LqB..., 37Vu..., bc1qcr8t..., zpub6rFR..., bc1p5cyx..., bc1p4qhjn... (exact spec).'],
        ['Electrum v2+', 'spesmilo/electrum test_mnemonic.py: prefix 100/01/101/102 detection + PBKDF2 seeds (with & without passphrase).'],
        ['BIP-38', 'Vectors #1 (uncompressed 6PRVW...) & #3 (compressed 6PYNK...) with passphrase "TestingOneTwoThree".'],
        ['BIP-67 / BIP-380', 'Lexicographical pubkey sorting + 8-char output descriptor checksum validation.'],
        ['BIP-137 / BIP-340 / PSBT', 'All 4 BIP-137 modes, 64B Schnorr, ECDSA, P2WPKH + P2TR + 2-of-3 P2WSH combine/finalize.'],
        ['Backups & Shamir', 'AES-256-GCM AAD/ciphertext tamper rejection, BSM1 checksum/duplicate/threshold checks, watch-only zero-leak check.'],
      ],
    },
    bullets: [
      'Always test with `testnet` / `signet` / `regtest` before sending mainnet BTC.',
      'For high-value cold storage, download the release and disconnect from the internet (or run `npm run web` offline).',
      'Never share your seed phrase, WIF, `xprv`/`zprv`, or BIP-38 passphrase. Only share public addresses, `xpub`/`zpub`, or Output Descriptors (carefully — descriptors reveal balances/privacy).',
    ],
  },
];
