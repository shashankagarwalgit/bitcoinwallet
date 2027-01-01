import bs58check from 'bs58check';
import * as wif from 'wif';
import { ecc, ECPair, SECP256K1_N } from './ecc.js';
import { getNetwork, VERSION_PREFIX_MAP, getSlip0132ByPrefix } from './networks.js';
import { sha256, hash160, computeTaprootTweak } from './algorithms.js';
import { secureRandomBytes, wipeBytes } from './security-core.js';
import {
  bytesToHex,
  hexToBytes,
  bytesToBinary,
  bytesToBase64,
  bytesToBigInt,
  bigIntToBytes,
  utf8ToBytes,
  uint32BE,
  readUint32BE,
  isHex,
} from './utils.js';

/**
 * Validate a 32-byte private key scalar (1 <= d < n).
 * @param {Uint8Array} privBytes
 * @returns {boolean}
 */
export function isValidPrivateKey(privBytes) {
  if (!(privBytes instanceof Uint8Array) || privBytes.length !== 32) return false;
  return ecc.isPrivate(privBytes);
}

/**
 * Generate a fresh CSPRNG secp256k1 private key (32 bytes).
 * Loops cleanly if the astronomical edge case (d == 0 || d >= n) occurs.
 * @param {string} [extraEntropy]
 * @returns {Uint8Array}
 */
export function generatePrivateKeyBytes(extraEntropy) {
  let attempt = 0;
  while (attempt < 16) {
    const extra = extraEntropy ? `${extraEntropy}${attempt > 0 ? '#' + attempt : ''}` : undefined;
    const candidate = secureRandomBytes(32, extra);
    if (isValidPrivateKey(candidate)) return candidate;
    wipeBytes(candidate);
    attempt++;
  }
  throw new Error('Failed to generate valid secp256k1 private key');
}

/**
 * Encode 32-byte private key into WIF format.
 * @param {Uint8Array} privateKey
 * @param {string} [network='mainnet']
 * @param {boolean} [compressed=true]
 * @returns {string}
 */
export function privateKeyToWif(privateKey, network = 'mainnet', compressed = true) {
  if (!isValidPrivateKey(privateKey)) {
    throw new Error('Invalid 32-byte secp256k1 private key');
  }
  const net = getNetwork(network);
  return wif.encode({
    version: net.wif,
    privateKey,
    compressed,
  });
}

/**
 * Decode a WIF private key string and detect its network + compression flag.
 * @param {string} wifStr
 */
export function decodeWif(wifStr) {
  const decoded = wif.decode(String(wifStr).trim());
  const network = decoded.version === 0x80 ? 'mainnet'
    : decoded.version === 0xef ? 'testnet'
    : 'unknown';
  if (network === 'unknown') {
    throw new Error(`Unrecognized WIF version byte: 0x${decoded.version.toString(16)}`);
  }
  if (!isValidPrivateKey(decoded.privateKey)) {
    throw new Error('WIF decoded to an invalid secp256k1 private key');
  }
  return {
    privateKey: new Uint8Array(decoded.privateKey),
    privateKeyHex: bytesToHex(decoded.privateKey),
    versionByte: decoded.version,
    compressed: decoded.compressed,
    network,
  };
}

/**
 * Validate and derive private key from a Casascius-style Mini Private Key (starts with 'S', 22/26/30 chars).
 * Valid iff SHA-256(miniKey + '?')[0] === 0x00; private key = SHA-256(miniKey).
 * @param {string} miniKey
 */
export function parseMiniPrivateKey(miniKey) {
  const clean = String(miniKey).trim();
  if (!clean.startsWith('S') || ![22, 26, 30].includes(clean.length)) {
    throw new Error('Mini private key must start with "S" and be 22, 26, or 30 characters long');
  }
  const check = sha256(utf8ToBytes(clean + '?'));
  if (check[0] !== 0x00) {
    throw new Error('Invalid mini private key checksum (SHA-256(key + "?")[0] != 0x00)');
  }
  const priv = sha256(utf8ToBytes(clean));
  if (!isValidPrivateKey(priv)) {
    throw new Error('Mini private key hashes to invalid scalar');
  }
  return priv;
}

/**
 * Generate a valid 30-character Casascius Mini Private Key (for vintage physical coins/curiosity).
 * @param {number} [length=30]
 */
export function generateMiniPrivateKey(length = 30) {
  if (![22, 26, 30].includes(length)) {
    throw new Error('Mini private key length must be 22, 26, or 30');
  }
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  while (true) {
    const rand = secureRandomBytes(length - 1);
    let candidate = 'S';
    for (let i = 0; i < rand.length; i++) {
      candidate += alphabet[rand[i] % alphabet.length];
    }
    const check = sha256(utf8ToBytes(candidate + '?'));
    if (check[0] === 0x00) {
      const privateKey = sha256(utf8ToBytes(candidate));
      if (isValidPrivateKey(privateKey)) {
        return { miniKey: candidate, privateKey, privateKeyHex: bytesToHex(privateKey) };
      }
    }
  }
}

/**
 * Export full representation of a secp256k1 private key across all standard formats.
 * @param {Uint8Array | string} privateKeyInput 32-byte Uint8Array or 64-char hex or WIF
 * @param {string} [network='mainnet']
 */
export function formatPrivateKeyDetails(privateKeyInput, network = 'mainnet') {
  let priv;
  let inferredNet = network;
  let inferredCompressed = true;
  if (typeof privateKeyInput === 'string') {
    const clean = privateKeyInput.trim();
    if (isHex(clean, 32)) {
      priv = hexToBytes(clean);
    } else if (clean.startsWith('S') && [22, 26, 30].includes(clean.length)) {
      priv = parseMiniPrivateKey(clean);
    } else {
      const w = decodeWif(clean);
      priv = w.privateKey;
      inferredCompressed = w.compressed;
      if (!network) inferredNet = w.network;
    }
  } else {
    priv = new Uint8Array(privateKeyInput);
  }
  if (!isValidPrivateKey(priv)) {
    throw new Error('Private key is not a valid secp256k1 scalar (1 <= d < n)');
  }
  const net = getNetwork(inferredNet || 'mainnet');
  const d = bytesToBigInt(priv);
  const pubCompressed = ecc.pointFromScalar(priv, true);
  const pubUncompressed = ecc.pointFromScalar(priv, false);
  const xOnly = pubCompressed.slice(1, 33);
  const taproot = computeTaprootTweak(xOnly);
  const fp = hash160(pubCompressed).slice(0, 4);

  return {
    network: net.name,
    privateKey: {
      hex: bytesToHex(priv),
      wifCompressed: privateKeyToWif(priv, net.name, true),
      wifUncompressed: privateKeyToWif(priv, net.name, false),
      decimal: d.toString(10),
      binary: bytesToBinary(priv),
      base64: bytesToBase64(priv),
      curveRangeCheck: d >= 1n && d < SECP256K1_N,
      inputWasCompressed: inferredCompressed,
    },
    publicKey: {
      compressed: bytesToHex(pubCompressed),
      uncompressed: bytesToHex(pubUncompressed),
      xOnly: bytesToHex(xOnly),
      xOnlyParity: pubCompressed[0] === 0x02 ? 0 : 1,
      xCoordHex: bytesToHex(pubUncompressed.slice(1, 33)),
      yCoordHex: bytesToHex(pubUncompressed.slice(33, 65)),
      taprootTweakedXOnly: taproot.outputKeyXOnly,
      taprootTweakedParity: taproot.outputKeyParity,
      taprootTweakHash: taproot.tweakHash,
      hash160Compressed: bytesToHex(hash160(pubCompressed)),
      hash160Uncompressed: bytesToHex(hash160(pubUncompressed)),
      sha256Compressed: bytesToHex(sha256(pubCompressed)),
      fingerprint: bytesToHex(fp),
    },
  };
}

/**
 * Parse and format any public key (compressed 33B, uncompressed 65B, or x-only 32B hex).
 * @param {string | Uint8Array} pubkeyInput
 */
export function formatPublicKeyDetails(pubkeyInput) {
  const bytes = typeof pubkeyInput === 'string' ? hexToBytes(pubkeyInput) : pubkeyInput;
  if (bytes.length === 32) {
    if (!ecc.isXOnlyPoint(bytes)) {
      throw new Error('Invalid 32-byte x-only public key');
    }
    const evenCompressed = new Uint8Array(33);
    evenCompressed[0] = 0x02;
    evenCompressed.set(bytes, 1);
    const uncompressed = ecc.pointCompress(evenCompressed, false);
    const taproot = computeTaprootTweak(bytes);
    return {
      format: 'x-only (32 bytes, BIP-340)',
      xOnly: bytesToHex(bytes),
      assumedEvenCompressed: bytesToHex(evenCompressed),
      assumedEvenUncompressed: bytesToHex(uncompressed),
      hash160AssumedEven: bytesToHex(hash160(evenCompressed)),
      taprootTweakedXOnly: taproot.outputKeyXOnly,
      taprootTweakedParity: taproot.outputKeyParity,
      fingerprintAssumedEven: bytesToHex(hash160(evenCompressed).slice(0, 4)),
    };
  }
  if ((bytes.length === 33 || bytes.length === 65) && ecc.isPoint(bytes)) {
    const compressed = ecc.pointCompress(bytes, true);
    const uncompressed = ecc.pointCompress(bytes, false);
    const xOnly = compressed.slice(1, 33);
    const taproot = computeTaprootTweak(xOnly);
    return {
      format: bytes.length === 33 ? 'compressed (33 bytes)' : 'uncompressed (65 bytes)',
      compressed: bytesToHex(compressed),
      uncompressed: bytesToHex(uncompressed),
      xOnly: bytesToHex(xOnly),
      xOnlyParity: compressed[0] === 0x02 ? 0 : 1,
      xCoordHex: bytesToHex(uncompressed.slice(1, 33)),
      yCoordHex: bytesToHex(uncompressed.slice(33, 65)),
      hash160Compressed: bytesToHex(hash160(compressed)),
      hash160Uncompressed: bytesToHex(hash160(uncompressed)),
      sha256Compressed: bytesToHex(sha256(compressed)),
      taprootTweakedXOnly: taproot.outputKeyXOnly,
      taprootTweakedParity: taproot.outputKeyParity,
      fingerprint: bytesToHex(hash160(compressed).slice(0, 4)),
    };
  }
  throw new Error('Invalid public key. Expected 32-byte x-only, 33-byte compressed, or 65-byte uncompressed hex.');
}

/**
 * Inspect an extended key (xpub/xprv/ypub/yprv/zpub/zprv/Ypub/Zpub/tpub/tprv/upub/uprv/vpub/vprv/Upub/Vpub).
 * @param {string} extKey
 */
export function inspectExtendedKey(extKey) {
  const clean = String(extKey).trim();
  const data = bs58check.decode(clean);
  if (data.length !== 78) {
    throw new Error(`Invalid extended key length (${data.length} bytes, expected 78)`);
  }
  const version = readUint32BE(data, 0);
  const meta = VERSION_PREFIX_MAP[version];
  if (!meta) {
    throw new Error(`Unknown extended key version bytes: 0x${version.toString(16).padStart(8, '0')}`);
  }
  const depth = data[4];
  const parentFingerprint = bytesToHex(data.slice(5, 9));
  const index = readUint32BE(data, 9);
  const isHardened = index >= 0x80000000;
  const chainCode = bytesToHex(data.slice(13, 45));
  const keyData = data.slice(45, 78);

  const result = {
    extendedKey: clean,
    prefix: meta.prefix,
    versionHex: '0x' + version.toString(16).padStart(8, '0'),
    network: meta.network,
    isPrivate: meta.isPrivate,
    scriptTypeHint: meta.scriptType,
    bipPurposeHint: meta.purpose,
    depth,
    parentFingerprint,
    childIndex: isHardened ? `${index - 0x80000000}'` : String(index),
    childIndexRaw: index,
    chainCode,
  };

  if (meta.isPrivate) {
    const priv = keyData.slice(1, 33);
    const pub = ecc.pointFromScalar(priv, true);
    result.privateKeyHex = bytesToHex(priv);
    result.publicKeyCompressed = bytesToHex(pub);
    result.fingerprint = bytesToHex(hash160(pub).slice(0, 4));
  } else {
    result.publicKeyCompressed = bytesToHex(keyData);
    result.fingerprint = bytesToHex(hash160(keyData).slice(0, 4));
  }
  return result;
}

/**
 * Convert an extended key between SLIP-0132 prefixes (e.g., xpub -> zpub, zpub -> xpub, tpub -> vpub).
 * Preserves depth, parent fingerprint, index, chain code, and key material byte-for-byte.
 * @param {string} extKey
 * @param {string} targetPrefix
 */
export function convertExtendedKey(extKey, targetPrefix) {
  const clean = String(extKey).trim();
  const data = new Uint8Array(bs58check.decode(clean));
  if (data.length !== 78) {
    throw new Error('Invalid extended key length (expected 78 bytes)');
  }
  const sourceVersion = readUint32BE(data, 0);
  const sourceMeta = VERSION_PREFIX_MAP[sourceVersion];
  if (!sourceMeta) {
    throw new Error(`Unknown source extended key version: 0x${sourceVersion.toString(16)}`);
  }
  const targetMeta = getSlip0132ByPrefix(targetPrefix);
  if (sourceMeta.isPrivate !== targetMeta.isPrivate) {
    throw new Error(
      `Cannot convert ${sourceMeta.isPrivate ? 'private' : 'public'} key (${sourceMeta.prefix}) to ${targetMeta.isPrivate ? 'private' : 'public'} prefix (${targetPrefix})`,
    );
  }
  data.set(uint32BE(targetMeta.version), 0);
  const converted = bs58check.encode(data);
  return {
    sourcePrefix: sourceMeta.prefix,
    targetPrefix: targetMeta.prefix,
    sourceNetwork: sourceMeta.network,
    targetNetwork: targetMeta.network,
    converted,
  };
}

/**
 * Normalize an extended key to standard BIP-32 xpub/xprv (mainnet) or tpub/tprv (testnet)
 * so bip32.fromBase58 can parse SLIP-0132 keys (ypub, zpub, Ypub, Zpub, upub, vpub, Upub, Vpub).
 * @param {string} extKey
 */
export function normalizeExtendedKeyForBip32(extKey) {
  const info = inspectExtendedKey(extKey);
  const target = info.network === 'mainnet'
    ? (info.isPrivate ? 'xprv' : 'xpub')
    : (info.isPrivate ? 'tprv' : 'tpub');
  const normalized = info.prefix === target ? extKey.trim() : convertExtendedKey(extKey, target).converted;
  return { normalized, info };
}

/**
 * Convert decimal/binary/base64/hex string into a validated 32-byte private key.
 * @param {string} value
 * @param {'hex' | 'decimal' | 'binary' | 'wif' | 'mini'} format
 */
export function parsePrivateKeyAnyFormat(value, format = 'auto') {
  const clean = String(value).trim();
  if (format === 'decimal') {
    const n = BigInt(clean);
    if (n < 1n || n >= SECP256K1_N) throw new Error('Decimal private key out of secp256k1 range [1, n-1]');
    return { privateKey: bigIntToBytes(n, 32), detectedFormat: 'decimal', compressed: true };
  }
  if (format === 'binary') {
    const bits = clean.replace(/[\s_]+/g, '');
    if (!/^[01]{256}$/.test(bits)) throw new Error('Binary private key must be exactly 256 bits');
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    if (!isValidPrivateKey(out)) throw new Error('Binary private key out of range');
    return { privateKey: out, detectedFormat: 'binary', compressed: true };
  }
  if (format === 'mini') {
    return { privateKey: parseMiniPrivateKey(clean), detectedFormat: 'mini', compressed: true };
  }
  if (format === 'wif') {
    const w = decodeWif(clean);
    return { privateKey: w.privateKey, detectedFormat: w.compressed ? 'wif-compressed' : 'wif-uncompressed', compressed: w.compressed, network: w.network };
  }
  if (format === 'hex' || (format === 'auto' && isHex(clean, 32))) {
    const priv = hexToBytes(clean);
    if (!isValidPrivateKey(priv)) throw new Error('Hex private key out of secp256k1 range');
    return { privateKey: priv, detectedFormat: 'hex', compressed: true };
  }
  if (format === 'auto' && clean.startsWith('S') && [22, 26, 30].includes(clean.length)) {
    return { privateKey: parseMiniPrivateKey(clean), detectedFormat: 'mini', compressed: true };
  }
  if (format === 'auto' && /^[01\s_]{256,}$/.test(clean) && clean.replace(/[\s_]+/g, '').length === 256) {
    return parsePrivateKeyAnyFormat(clean, 'binary');
  }
  if (format === 'auto' && /^[0-9]+$/.test(clean)) {
    return parsePrivateKeyAnyFormat(clean, 'decimal');
  }
  // Try WIF
  const w = decodeWif(clean);
  return { privateKey: w.privateKey, detectedFormat: w.compressed ? 'wif-compressed' : 'wif-uncompressed', compressed: w.compressed, network: w.network };
}

/**
 * Create an ECPair instance from 32-byte private key.
 */
export function makeKeyPair(privateKey, network = 'mainnet', compressed = true) {
  const net = getNetwork(network);
  return ECPair.fromPrivateKey(privateKey, { network: net, compressed });
}
