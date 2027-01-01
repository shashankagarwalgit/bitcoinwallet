import { wordlist as english } from '@scure/bip39/wordlists/english.js';
import { validateMnemonic as scureValidateMnemonic } from '@scure/bip39';
import { bip32 } from './ecc.js';
import { hmacSha512, pbkdf2Sha512 } from './algorithms.js';
import { getNetwork, toBitcoinJsNetwork, getSlip0132ForScriptType } from './networks.js';
import { convertExtendedKey, privateKeyToWif } from './keys.js';
import { deriveAddressFromPubkey, formatDescriptorOrigin } from './addresses.js';
import { generateFullHDWallet } from './hd.js';
import { secureRandomBytes } from './security-core.js';
import { bytesToHex, bytesToBigInt, utf8ToBytes, addDescriptorChecksum } from './utils.js';

/**
 * Official Electrum v2+ seed version prefixes (from spesmilo/electrum electrum/version.py).
 * Evaluated on HMAC-SHA512(key="Seed version", data=normalizeElectrumText(mnemonic)).hex().
 */
export const ELECTRUM_SEED_PREFIXES = {
  standard: '01',     // Legacy P2PKH (m/0/i receive, m/1/i change)
  segwit: '100',      // Native SegWit P2WPKH (m/0'/0/i receive, m/0'/1/i change)
  '2fa': '101',       // TrustedCoin 2FA Legacy (detection only)
  '2fa_segwit': '102', // TrustedCoin 2FA SegWit (detection only)
};

const ELECTRUM_HMAC_KEY = utf8ToBytes('Seed version');

/**
 * Normalize text per Electrum's normalize_text() specification:
 * NFKD, lowercase, collapse whitespace runs to single ASCII space, trim.
 * Note: For Japanese/Chinese/Korean seeds, spaces around CJK words are preserved as single ASCII space.
 */
export function normalizeElectrumText(text) {
  return String(text || '')
    .normalize('NFKD')
    .toLowerCase()
    .trim()
    .split(/[\s\u3000]+/)
    .filter(Boolean)
    .join(' ');
}

/**
 * Encode a positive BigInt into an Electrum v2+ mnemonic using base-2048 (LSBF order).
 * Mirrors spesmilo/electrum Mnemonic.mnemonic_encode().
 * @param {bigint} num
 * @param {string[]} [wordlist=english]
 */
export function electrumEncodeBigInt(num, wordlist = english) {
  let i = BigInt(num);
  if (i <= 0n) throw new Error('Entropy integer must be positive');
  const n = BigInt(wordlist.length);
  const words = [];
  while (i > 0n) {
    words.push(wordlist[Number(i % n)]);
    i /= n;
  }
  return words.join(' ');
}

/**
 * Decode an Electrum v2+ mnemonic back to its entropy BigInt.
 * Mirrors spesmilo/electrum Mnemonic.mnemonic_decode().
 * @param {string} mnemonic
 * @param {string[]} [wordlist=english]
 */
export function electrumDecodeToBigInt(mnemonic, wordlist = english) {
  const words = normalizeElectrumText(mnemonic).split(' ').filter(Boolean);
  const n = BigInt(wordlist.length);
  const indexMap = new Map(wordlist.map((w, idx) => [w, BigInt(idx)]));
  let i = 0n;
  for (let idx = words.length - 1; idx >= 0; idx--) {
    const pos = indexMap.get(words[idx]);
    if (pos === undefined) {
      throw new Error(`Unknown word "${words[idx]}" in Electrum English wordlist`);
    }
    i = i * n + pos;
  }
  return i;
}

/**
 * Compute Electrum seed version HMAC-SHA512 digest hex.
 * @param {string} mnemonic
 * @returns {string}
 */
export function computeElectrumVersionHash(mnemonic) {
  const normalized = normalizeElectrumText(mnemonic);
  return bytesToHex(hmacSha512(ELECTRUM_HMAC_KEY, utf8ToBytes(normalized)));
}

/**
 * Check whether a phrase matches an Electrum v2+ seed version prefix.
 * @param {string} mnemonic
 * @param {string} [prefix='01']
 */
export function isElectrumNewSeed(mnemonic, prefix = ELECTRUM_SEED_PREFIXES.standard) {
  return computeElectrumVersionHash(mnemonic).startsWith(prefix);
}

/**
 * Detect seed type for any mnemonic phrase:
 * 'segwit' ('100'), 'standard' ('01'), '2fa' ('101'), '2fa_segwit' ('102'),
 * 'bip39-only' (valid BIP-39 English checksum without Electrum prefix), or 'invalid'.
 * @param {string} mnemonic
 */
export function detectElectrumSeedType(mnemonic) {
  const normalized = normalizeElectrumText(mnemonic);
  const versionHash = computeElectrumVersionHash(normalized);
  const isBip39Valid = scureValidateMnemonic(normalized, english);
  const words = normalized ? normalized.split(' ') : [];

  let matchedType = null;
  let matchedPrefix = null;
  // Check longer 3-hex prefixes before 2-hex prefix
  for (const [type, prefix] of [
    ['segwit', '100'],
    ['2fa', '101'],
    ['2fa_segwit', '102'],
    ['standard', '01'],
  ]) {
    if (versionHash.startsWith(prefix)) {
      matchedType = type;
      matchedPrefix = prefix;
      break;
    }
  }

  if (matchedType) {
    return {
      validElectrum: true,
      seedType: matchedType,
      seedPrefix: matchedPrefix,
      versionHashHex: versionHash.slice(0, 16) + '...',
      wordCount: words.length,
      alsoValidBip39Checksum: isBip39Valid,
      normalized,
      electrumWarning: null,
      derivationPath: matchedType === 'segwit' || matchedType === '2fa_segwit' ? "m/0'" : 'm',
      addressType: matchedType === 'segwit' || matchedType === '2fa_segwit' ? 'p2wpkh' : 'p2pkh',
    };
  }

  return {
    validElectrum: false,
    seedType: isBip39Valid ? 'bip39-only' : 'invalid',
    seedPrefix: null,
    versionHashHex: versionHash.slice(0, 16) + '...',
    wordCount: words.length,
    alsoValidBip39Checksum: isBip39Valid,
    normalized,
    electrumWarning: isBip39Valid
      ? 'This is a valid BIP-39 seed, NOT an Electrum versioned seed. Electrum warns that BIP-39 seeds may not be supported in future versions because they lack a version prefix. Generate a native Electrum SegWit (100) seed for warning-free Electrum restores, OR pair BIP-39 with BIP-380 output descriptors for universal long-term recovery.'
      : 'Not a recognized Electrum versioned seed or valid BIP-39 English seed.',
  };
}

/**
 * Derive Electrum 64-byte BIP-32 master seed using PBKDF2-HMAC-SHA512 with "electrum" salt.
 * Note: Distinct from BIP-39 which uses "mnemonic" + passphrase.
 * @param {string} mnemonic
 * @param {string} [passphrase='']
 */
export function electrumMnemonicToSeed(mnemonic, passphrase = '') {
  const normMnemonic = normalizeElectrumText(mnemonic);
  const normPass = normalizeElectrumText(passphrase);
  const seed = pbkdf2Sha512(normMnemonic, `electrum${normPass}`, 2048, 64);
  return {
    seed,
    seedHex: bytesToHex(seed),
    saltUsed: normPass ? 'electrum+<passphrase>' : 'electrum',
    normalizedMnemonic: normMnemonic,
  };
}

/**
 * Generate a genuine Electrum v2+ versioned seed phrase (zero warnings in Electrum!).
 * Follows spesmilo/electrum make_seed():
 *  - Ensures exact word count entropy (12 words = 132 bits, 24 words = 264 bits)
 *  - Brute-forces nonce until HMAC-SHA512("Seed version", phrase) starts with target prefix ('100' or '01')
 *  - Skips any candidate that accidentally passes BIP-39 checksum validation
 *
 * @param {object} [options]
 * @param {'segwit' | 'standard'} [options.seedType='segwit']
 * @param {12 | 24} [options.words=12]
 * @param {string} [options.extraEntropy]
 */
export function generateElectrumSeed(options = {}) {
  const seedType = String(options.seedType || 'segwit').toLowerCase();
  const prefix = ELECTRUM_SEED_PREFIXES[seedType];
  if (!prefix || seedType.startsWith('2fa')) {
    throw new Error('Supported Electrum seed generation types: "segwit" (prefix 100) or "standard" (prefix 01)');
  }
  const wordCount = Number(options.words || 12);
  if (wordCount !== 12 && wordCount !== 24) {
    throw new Error('Electrum native seed generation supports 12 words (132-bit) or 24 words (264-bit)');
  }

  const totalBits = wordCount * 11; // 132 or 264 bits
  const byteLen = Math.ceil(totalBits / 8); // 17 or 33 bytes
  const minEntropy = 1n << BigInt(totalBits - 11); // ensures exact wordCount words
  const mask = (1n << BigInt(totalBits)) - 1n;

  let baseEntropy = 0n;
  while (baseEntropy < minEntropy) {
    const raw = secureRandomBytes(byteLen, options.extraEntropy);
    baseEntropy = bytesToBigInt(raw) & mask;
  }

  let nonce = 0n;
  const maxIterations = 250000n;
  while (nonce < maxIterations) {
    nonce++;
    const candidateInt = (baseEntropy + nonce) & mask;
    if (candidateInt < minEntropy) {
      baseEntropy = minEntropy;
      continue;
    }
    const phrase = electrumEncodeBigInt(candidateInt, english);
    if (phrase.split(' ').length !== wordCount) continue;
    // Mirror Electrum make_seed(): avoid accidental valid BIP-39 checksum collision
    if (scureValidateMnemonic(phrase, english)) continue;
    const h = computeElectrumVersionHash(phrase);
    if (h.startsWith(prefix)) {
      return {
        mnemonic: phrase,
        words: phrase.split(' '),
        wordCount,
        entropyBits: totalBits,
        seedType,
        seedPrefix: prefix,
        versionHashHex: h.slice(0, 16) + '...',
        alsoValidBip39Checksum: false,
        nonceAttempts: Number(nonce),
        standard: `Electrum v2+ Versioned Seed (prefix ${prefix})`,
        electrumCompatible: true,
        electrumWarning: null,
      };
    }
  }
  throw new Error('Exceeded maximum nonce attempts while generating Electrum versioned seed');
}

/**
 * Generate or restore a full Electrum v2+ compatible wallet (Native SegWit '100' or Standard '01').
 * Matches Electrum's exact derivation paths and SLIP-0132 extended key versions (zprv/zpub, xprv/xpub).
 *
 * @param {object} [options]
 * @param {'segwit' | 'standard'} [options.seedType='segwit']
 * @param {12 | 24} [options.words=12]
 * @param {string} [options.mnemonic] Optional existing Electrum seed phrase to restore
 * @param {string} [options.passphrase=''] Optional Electrum seed extension passphrase
 * @param {string} [options.network='mainnet']
 * @param {number} [options.addressCount=5]
 * @param {string} [options.extraEntropy]
 */
export function generateElectrumWallet(options = {}) {
  const networkName = options.network || 'mainnet';
  const netInfo = getNetwork(networkName);
  const net = toBitcoinJsNetwork(networkName);
  const passphrase = options.passphrase || '';
  const addressCount = Number(options.addressCount ?? 5);

  let seedInfo;
  if (options.mnemonic) {
    const detected = detectElectrumSeedType(options.mnemonic);
    if (!detected.validElectrum) {
      throw new Error(detected.electrumWarning || 'Invalid Electrum seed phrase');
    }
    seedInfo = {
      mnemonic: detected.normalized,
      words: detected.normalized.split(' '),
      wordCount: detected.wordCount,
      entropyBits: detected.wordCount * 11,
      seedType: detected.seedType,
      seedPrefix: detected.seedPrefix,
      versionHashHex: detected.versionHashHex,
      alsoValidBip39Checksum: detected.alsoValidBip39Checksum,
    };
  } else {
    seedInfo = generateElectrumSeed({
      seedType: options.seedType || 'segwit',
      words: options.words || 12,
      extraEntropy: options.extraEntropy,
    });
  }

  const isSegwit = seedInfo.seedType === 'segwit' || seedInfo.seedType === '2fa_segwit';
  const addressType = isSegwit ? 'p2wpkh' : 'p2pkh';
  const derivationPath = isSegwit ? "m/0'" : 'm';

  const stretched = electrumMnemonicToSeed(seedInfo.mnemonic, passphrase);
  const root = bip32.fromSeed(stretched.seed, net);
  const accountNode = isSegwit ? root.deriveHardened(0) : root;

  const rawAccountXprv = accountNode.toBase58();
  const rawAccountXpub = accountNode.neutered().toBase58();
  const slip = getSlip0132ForScriptType(networkName, addressType);
  const defaultPrvPrefix = networkName === 'mainnet' ? 'xprv' : 'tprv';
  const defaultPubPrefix = networkName === 'mainnet' ? 'xpub' : 'tpub';

  const accountSlip0132Prv = slip.prvPrefix === defaultPrvPrefix
    ? rawAccountXprv
    : convertExtendedKey(rawAccountXprv, slip.prvPrefix).converted;
  const accountSlip0132Pub = slip.pubPrefix === defaultPubPrefix
    ? rawAccountXpub
    : convertExtendedKey(rawAccountXpub, slip.pubPrefix).converted;

  const masterFingerprint = bytesToHex(root.fingerprint);
  const descFn = isSegwit ? 'wpkh' : 'pkh';
  const originPath = isSegwit ? "0'" : '';
  const originExpr = originPath
    ? formatDescriptorOrigin(masterFingerprint, originPath, rawAccountXpub)
    : `[${masterFingerprint}]${rawAccountXpub}`;

  const receiveDescriptor = addDescriptorChecksum(`${descFn}(${originExpr}/0/*)`);
  const changeDescriptor = addDescriptorChecksum(`${descFn}(${originExpr}/1/*)`);

  const deriveBranch = (branch) => {
    const out = [];
    for (let i = 0; i < addressCount; i++) {
      const child = accountNode.derive(branch).derive(i);
      const addr = deriveAddressFromPubkey(child.publicKey, addressType, networkName);
      out.push({
        index: i,
        change: branch,
        path: isSegwit ? `m/0'/${branch}/${i}` : `m/${branch}/${i}`,
        address: addr.address,
        publicKeyHex: bytesToHex(child.publicKey),
        wif: child.privateKey ? privateKeyToWif(child.privateKey, networkName, true) : null,
        privateKeyHex: child.privateKey ? bytesToHex(child.privateKey) : null,
        scriptPubKeyHex: addr.scriptPubKeyHex,
      });
    }
    return out;
  };

  const receiveAddresses = deriveBranch(0);
  const changeAddresses = deriveBranch(1);

  return {
    walletType: 'electrum-v2',
    createdAt: new Date().toISOString(),
    network: netInfo.name,
    standard: `Electrum v2+ ${isSegwit ? 'Native SegWit' : 'Standard Legacy'} (prefix ${seedInfo.seedPrefix})`,
    mnemonic: seedInfo.mnemonic,
    wordCount: seedInfo.wordCount,
    entropyBits: seedInfo.entropyBits,
    electrumSeedType: seedInfo.seedType,
    seedPrefix: seedInfo.seedPrefix,
    versionHashHex: seedInfo.versionHashHex,
    hasPassphrase: passphrase.length > 0,
    saltMode: stretched.saltUsed,
    seedHex: stretched.seedHex,
    masterFingerprint,
    derivationPath,
    addressType,
    rootXprv: root.toBase58(),
    rootXpub: root.neutered().toBase58(),
    accountBip32Xprv: rawAccountXprv,
    accountBip32Xpub: rawAccountXpub,
    accountSlip0132Prv,
    accountSlip0132Pub,
    accountSlip0132PrvPrefix: slip.prvPrefix,
    accountSlip0132PubPrefix: slip.pubPrefix,
    receiveDescriptor,
    changeDescriptor,
    receiveAddresses,
    changeAddresses,
    electrumRestoreGuide: [
      '1. Open Electrum -> File -> New/Restore -> Standard Wallet',
      '2. Select "I already have a seed"',
      `3. Paste the ${seedInfo.wordCount}-word Electrum seed phrase (DO NOT check BIP39!)`,
      passphrase ? '4. Click Options -> check "Extend this seed with custom words" and enter your passphrase' : '4. Leave BIP39 unchecked — Electrum detects prefix "' + seedInfo.seedPrefix + '" automatically with zero warnings!',
      '5. Verify the first receiving address matches: ' + receiveAddresses[0].address,
    ],
    // Minimal Electrum-style watch-only descriptor export for Sparrow / Bitcoin Core interoperability
    watchOnlyDescriptorBundle: {
      format: 'bitcoin-output-descriptors',
      walletType: `electrum-${seedInfo.seedType}`,
      network: netInfo.name,
      receiveDescriptor,
      changeDescriptor,
      accountSlip0132Pub,
    },
  };
}

/**
 * Generate a comprehensive Future-Proof Recovery Kit combining:
 * 1) Native Electrum v2+ SegWit (100) versioned seed (zero warnings in Electrum)
 * 2) Universal BIP-39 seed + BIP-44/49/84/86 accounts (hardware wallets, Sparrow, Coldcard, Bitcoin Core)
 * 3) Complete BIP-380 Output Descriptors with checksums (eliminates path/script ambiguity permanently)
 * 4) Long-term standards & post-quantum readiness notes
 */
export function buildFutureProofRecoveryKit(options = {}) {
  const network = options.network || 'mainnet';
  const passphrase = options.passphrase || '';
  const addressCount = Number(options.addressCount ?? 3);

  const electrumWallet = generateElectrumWallet({
    seedType: options.electrumSeedType || 'segwit',
    words: Number(options.electrumWords || 12),
    passphrase,
    network,
    addressCount,
  });

  const bip39Wallet = generateFullHDWallet({
    words: Number(options.bip39Words || 24),
    language: options.language || 'english',
    passphrase,
    network,
    addressCount,
  });

  return {
    walletType: 'future-proof-recovery-kit',
    createdAt: new Date().toISOString(),
    network,
    recommendation:
      'Use the Electrum v2+ seed directly inside Electrum (zero deprecation warnings). Use the BIP-39 24-word seed + Output Descriptors for hardware wallets (Coldcard, Trezor, Ledger, BitBox), Sparrow, Nunchuk, BlueWallet, and Bitcoin Core.',
    electrum: electrumWallet,
    bip39: bip39Wallet,
    descriptors: {
      electrumReceive: electrumWallet.receiveDescriptor,
      electrumChange: electrumWallet.changeDescriptor,
      bip44Receive: bip39Wallet.accounts.bip44.receiveDescriptor,
      bip49Receive: bip39Wallet.accounts.bip49.receiveDescriptor,
      bip84Receive: bip39Wallet.accounts.bip84.receiveDescriptor,
      bip86Receive: bip39Wallet.accounts.bip86.receiveDescriptor,
    },
    futureProofChecklist: [
      'Record BOTH the seed phrase AND the BIP-380 Output Descriptors (with #checksum). Descriptors guarantee exact recovery of derivation path and script type even decades later.',
      'Prefer Native SegWit (P2WPKH bc1q...) or Taproot (P2TR bc1p...) for lower fees and modern wallet support.',
      'Avoid reusing addresses — especially for Taproot/P2WPKH — to minimize public key exposure (helpful against hypothetical future quantum threats like Shor’s algorithm).',
      'Keep encrypted backups (.btcwallet.json using AES-256-GCM + scrypt) alongside offline physical copies.',
      'Verify a small test restore in your chosen wallet (Electrum, Sparrow, or Bitcoin Core) before funding significant amounts.',
    ],
  };
}

/**
 * Structured comparison matrix explaining Electrum v2 seeds vs BIP-39 vs Output Descriptors vs Taproot.
 */
export function getFutureProofComparison() {
  return {
    whyElectrumWarnsAboutBip39:
      'Electrum deliberately omits BIP-39 as its native default because BIP-39 checksums are tightly coupled to a fixed wordlist and lack an embedded version number indicating whether the wallet is Legacy, SegWit, or 2FA. Electrum still reads BIP-39 when explicitly checked, but shows a warning that future versions may discourage/drop it.',
    standards: [
      {
        standard: 'Electrum v2+ Versioned Seed (prefix 100 / 01)',
        warningInElectrum: 'None (native default)',
        checksumMethod: 'HMAC-SHA512("Seed version", phrase) prefix',
        derivationPath: "SegWit: m/0'/0/i | Standard: m/0/i",
        pbkdf2Salt: '"electrum" + passphrase',
        crossWalletSupport: 'Electrum, Sparrow (import), BlueWallet, some forks',
        bestFor: 'Long-term Electrum-native cold storage with zero deprecation warnings',
      },
      {
        standard: 'BIP-39 + BIP-44/49/84/86',
        warningInElectrum: 'Yes ("may not be supported in future")',
        checksumMethod: 'SHA-256 checksum bits inside last word',
        derivationPath: "m/44' | m/49' | m/84' | m/86' / coin' / acct' / chain / i",
        pbkdf2Salt: '"mnemonic" + passphrase',
        crossWalletSupport: 'Universal (Trezor, Ledger, Coldcard, BitBox, Sparrow, Nunchuk, BlueWallet)',
        bestFor: 'Hardware wallets and maximum multi-vendor portability',
      },
      {
        standard: 'BIP-380 Output Descriptors',
        warningInElectrum: 'Watch-only / descriptor standard',
        checksumMethod: 'BIP-380 8-char BCH-like checksum (#xxxxxxxx)',
        derivationPath: 'Explicitly embedded ([fingerprint/path]xpub/...)',
        pbkdf2Salt: 'N/A (describes script + key origin directly)',
        crossWalletSupport: 'Bitcoin Core v23+, Sparrow, Coldcard, Liana, Nunchuk, Electrum',
        bestFor: 'Eliminating path/script ambiguity permanently for multisig & single-sig backups',
      },
      {
        standard: 'Taproot (BIP-86 / P2TR) & Post-Quantum Awareness',
        warningInElectrum: 'Partial/emerging across wallets',
        checksumMethod: 'Bech32m (BIP-350)',
        derivationPath: "m/86'/0'/0'/chain/i",
        pbkdf2Salt: 'Uses BIP-39 / descriptor keys',
        crossWalletSupport: 'Bitcoin Core, Sparrow, Coldcard, Trezor, Ledger, BlueWallet',
        bestFor: 'Lowest spend fees, Schnorr signatures, future script-path upgrades (Miniscript / Tapscript). Always avoid address reuse to protect unspent pubkeys.',
      },
    ],
  };
}
