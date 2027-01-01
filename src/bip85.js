import { bip32 } from './ecc.js';
import { hmacSha512 } from './algorithms.js';
import { getNetwork, toBitcoinJsNetwork } from './networks.js';
import { entropyHexToMnemonic, getWordlist } from './mnemonic.js';
import { privateKeyToWif } from './keys.js';
import { bytesToHex, utf8ToBytes } from './utils.js';

const BIP85_HMAC_KEY = utf8ToBytes('bip-entropy-from-k');

const BIP85_BIP39_LANG_CODES = {
  english: 0,
  japanese: 1,
  korean: 2,
  spanish: 3,
  'simplified-chinese': 4,
  'traditional-chinese': 5,
  french: 6,
  italian: 7,
  czech: 8,
  portuguese: 9,
};

/**
 * Derive raw 64-byte BIP-85 entropy at a given hardened derivation path.
 * @param {string | object} rootOrXprv BIP-32 root xprv string or bip32 node
 * @param {string} path BIP-85 path starting with m/83696968'/...
 * @param {string} [networkName='mainnet']
 */
export function deriveBip85Entropy(rootOrXprv, path, networkName = 'mainnet') {
  const net = toBitcoinJsNetwork(networkName);
  const root = typeof rootOrXprv === 'string' ? bip32.fromBase58(rootOrXprv.trim(), net) : rootOrXprv;
  if (root.isNeutered()) {
    throw new Error('BIP-85 requires a private master extended key (xprv/tprv)');
  }
  const child = root.derivePath(path);
  if (!child.privateKey) {
    throw new Error('Failed to derive BIP-85 child private key');
  }
  return hmacSha512(BIP85_HMAC_KEY, child.privateKey);
}

/**
 * Derive a deterministic child BIP-39 mnemonic from a master BIP-32 root key (BIP-85 Application 39).
 * Path: m/83696968'/39'/{language_code}'/{word_count}'/{index}'
 *
 * @param {string | object} rootOrXprv
 * @param {object} [options]
 * @param {number} [options.words=12] 12 | 18 | 24
 * @param {number} [options.index=0]
 * @param {string} [options.language='english']
 * @param {string} [options.network='mainnet']
 */
export function deriveBip85Mnemonic(rootOrXprv, options = {}) {
  const words = Number(options.words ?? 12);
  if (![12, 18, 24].includes(words)) {
    throw new Error('BIP-85 BIP-39 child mnemonic supports 12, 18, or 24 words');
  }
  const index = Number(options.index ?? 0);
  if (!Number.isInteger(index) || index < 0 || index >= 0x80000000) {
    throw new Error('BIP-85 index must be a non-negative integer < 2^31');
  }
  const language = String(options.language || 'english').toLowerCase();
  const langCode = BIP85_BIP39_LANG_CODES[language];
  if (langCode === undefined) {
    throw new Error(`Unsupported BIP-85 language "${language}". Supported: ${Object.keys(BIP85_BIP39_LANG_CODES).join(', ')}`);
  }
  // Ensure wordlist loads cleanly
  getWordlist(language);

  const path = `m/83696968'/39'/${langCode}'/${words}'/${index}'`;
  const entropy64 = deriveBip85Entropy(rootOrXprv, path, options.network || 'mainnet');
  const entropyLen = words === 12 ? 16 : words === 18 ? 24 : 32;
  const entropy = entropy64.slice(0, entropyLen);
  const mnemonicData = entropyHexToMnemonic(entropy, language);

  return {
    application: 'bip39',
    path,
    language,
    words,
    index,
    entropyHex: bytesToHex(entropy),
    mnemonic: mnemonicData.mnemonic,
  };
}

/**
 * Derive a deterministic WIF private key via BIP-85 Application 2.
 * Path: m/83696968'/2'/{index}'
 */
export function deriveBip85Wif(rootOrXprv, options = {}) {
  const index = Number(options.index ?? 0);
  const networkName = options.network || 'mainnet';
  const path = `m/83696968'/2'/${index}'`;
  const entropy = deriveBip85Entropy(rootOrXprv, path, networkName).slice(0, 32);
  return {
    application: 'wif',
    path,
    index,
    network: getNetwork(networkName).name,
    privateKeyHex: bytesToHex(entropy),
    wif: privateKeyToWif(entropy, networkName, true),
  };
}

/**
 * Derive a deterministic child BIP-32 XPRV via BIP-85 Application 32.
 * Path: m/83696968'/32'/{index}'
 */
export function deriveBip85Xprv(rootOrXprv, options = {}) {
  const index = Number(options.index ?? 0);
  const networkName = options.network || 'mainnet';
  const path = `m/83696968'/32'/${index}'`;
  const entropy = deriveBip85Entropy(rootOrXprv, path, networkName);
  const chainCode = entropy.slice(0, 32);
  const privateKey = entropy.slice(32, 64);
  const node = bip32.fromPrivateKey(privateKey, chainCode, toBitcoinJsNetwork(networkName));
  return {
    application: 'xprv',
    path,
    index,
    network: getNetwork(networkName).name,
    xprv: node.toBase58(),
    xpub: node.neutered().toBase58(),
    fingerprint: bytesToHex(node.fingerprint),
  };
}

/**
 * Derive deterministic raw hex bytes via BIP-85 Application 128169.
 * Path: m/83696968'/128169'/{numBytes}'/{index}'
 */
export function deriveBip85Hex(rootOrXprv, options = {}) {
  const numBytes = Number(options.bytes ?? 32);
  if (!Number.isInteger(numBytes) || numBytes < 16 || numBytes > 64) {
    throw new Error('BIP-85 hex numBytes must be between 16 and 64');
  }
  const index = Number(options.index ?? 0);
  const path = `m/83696968'/128169'/${numBytes}'/${index}'`;
  const entropy = deriveBip85Entropy(rootOrXprv, path, options.network || 'mainnet').slice(0, numBytes);
  return {
    application: 'hex',
    path,
    index,
    bytes: numBytes,
    hex: bytesToHex(entropy),
  };
}
