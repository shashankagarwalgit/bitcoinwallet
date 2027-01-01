/**
 * Pure browser-compatible barrel export (zero node:* imports).
 * Powers the live GitHub Pages static web app identically to the Node.js library!
 */

export * from './networks.js';
export * from './utils.js';
export * from './security-core.js';
export * from './algorithms.js';
export * from './mnemonic.js';
export * from './electrum.js';
export * from './keys.js';
export * from './addresses.js';
export * from './hd.js';
export * from './bip38.js';
export * from './bip85.js';
export * from './multisig.js';
export * from './shamir.js';
export * from './backup-core.js';
export * from './signing.js';
export * from './psbt.js';
export * from './qr-core.js';
export { ecc, bitcoin } from './ecc.js';
export { toBitcoinJsNetwork } from './networks.js';
export { privateKeyToWif } from './keys.js';
export { bytesToHex } from './utils.js';

import { ecc, bitcoin } from './ecc.js';
import { toBitcoinJsNetwork, getNetwork } from './networks.js';
import { privateKeyToWif } from './keys.js';
import { secureRandomBytes } from './security-core.js';
import { bytesToHex } from './utils.js';

const BASE58_CHARS = new Set('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz');
const BECH32_CHARS = new Set('qpzry9x8gf2tvdw0s3jn54khce6mua7l');

/**
 * Validate vanity search pattern against target alphabet (isomorphic).
 */
export function validateVanityPattern(pattern, addressType = 'p2wpkh', matchMode = 'prefix', caseSensitive = true) {
  const clean = String(pattern || '').trim();
  if (!clean) throw new Error('Vanity pattern cannot be empty');
  const type = String(addressType || 'p2wpkh').toLowerCase();
  const isBech = type === 'p2wpkh' || type === 'p2tr';

  if (isBech) {
    const lower = clean.toLowerCase();
    for (const ch of lower) {
      if (!BECH32_CHARS.has(ch)) {
        throw new Error(`Character "${ch}" is invalid in Bech32/Bech32m addresses (forbidden: 1, b, i, o).`);
      }
    }
    const avgAttempts = Math.pow(32, lower.length);
    return {
      valid: true,
      alphabet: 'bech32 (32 chars, case-insensitive)',
      pattern: lower,
      effectiveCaseSensitive: false,
      expectedAttempts: avgAttempts,
      difficultyLabel: avgAttempts > 1e8 ? 'extreme (may take hours/days)' : avgAttempts > 1e6 ? 'hard (minutes)' : avgAttempts > 1e4 ? 'medium (seconds)' : 'easy (instant)',
    };
  }

  for (const ch of clean) {
    if (!BASE58_CHARS.has(ch)) {
      throw new Error(`Character "${ch}" is invalid in Base58Check addresses (forbidden: 0, O, I, l).`);
    }
  }
  const base = caseSensitive ? 58 : 34;
  const avgAttempts = Math.pow(base, clean.length);
  return {
    valid: true,
    alphabet: 'base58 (58 chars)',
    pattern: clean,
    effectiveCaseSensitive: Boolean(caseSensitive),
    expectedAttempts: avgAttempts,
    difficultyLabel: avgAttempts > 1e8 ? 'extreme (may take hours/days)' : avgAttempts > 1e6 ? 'hard (minutes)' : avgAttempts > 1e4 ? 'medium (seconds)' : 'easy (instant)',
  };
}

/**
 * Browser-safe non-blocking vanity address generator (yields to event loop periodically).
 */
export async function generateVanityAddress(options = {}) {
  const addressType = String(options.addressType || 'p2wpkh').toLowerCase();
  const matchMode = String(options.matchMode || 'prefix').toLowerCase();
  const networkName = getNetwork(options.network || 'mainnet').name;
  const net = toBitcoinJsNetwork(networkName);
  const validation = validateVanityPattern(options.pattern, addressType, matchMode, Boolean(options.caseSensitive));
  const needle = validation.effectiveCaseSensitive ? validation.pattern : validation.pattern.toLowerCase();
  const maxAttempts = Number(options.maxAttempts || 100000);
  const skip = (addressType === 'p2wpkh' || addressType === 'p2tr') ? (networkName === 'regtest' ? 6 : 4) : 1;

  const start = Date.now();
  let attempts = 0;

  while (attempts < maxAttempts) {
    const chunkEnd = Math.min(attempts + 250, maxAttempts);
    for (; attempts < chunkEnd; attempts++) {
      const priv = secureRandomBytes(32);
      if (!ecc.isPrivate(priv)) continue;
      const pub = ecc.pointFromScalar(priv, true);
      let address;
      if (addressType === 'p2pkh') address = bitcoin.payments.p2pkh({ pubkey: pub, network: net }).address;
      else if (addressType === 'p2sh-p2wpkh') {
        const p2wpkh = bitcoin.payments.p2wpkh({ pubkey: pub, network: net });
        address = bitcoin.payments.p2sh({ redeem: p2wpkh, network: net }).address;
      } else if (addressType === 'p2tr') {
        address = bitcoin.payments.p2tr({ internalPubkey: pub.slice(1, 33), network: net }).address;
      } else {
        address = bitcoin.payments.p2wpkh({ pubkey: pub, network: net }).address;
      }

      const hay = validation.effectiveCaseSensitive ? address : address.toLowerCase();
      const matched = matchMode === 'suffix'
        ? hay.endsWith(needle)
        : matchMode === 'contains'
          ? hay.includes(needle)
          : (hay.slice(skip).startsWith(needle) || hay.startsWith(needle));

      if (matched) {
        const elapsedMs = Math.max(Date.now() - start, 1);
        return {
          found: true,
          address,
          addressType,
          network: networkName,
          pattern: validation.pattern,
          matchMode,
          privateKeyHex: bytesToHex(priv),
          wif: privateKeyToWif(priv, networkName, true),
          publicKeyHex: bytesToHex(pub),
          attempts: attempts + 1,
          elapsedMs,
          ratePerSec: Math.round(((attempts + 1) / elapsedMs) * 1000),
          expectedAttempts: validation.expectedAttempts,
        };
      }
    }
    const elapsedMs = Math.max(Date.now() - start, 1);
    options.onProgress?.({ attempts, rate: Math.round((attempts / elapsedMs) * 1000), elapsedMs });
    await new Promise((r) => setTimeout(r, 0));
  }

  const elapsedMs = Math.max(Date.now() - start, 1);
  return {
    found: false,
    pattern: validation.pattern,
    matchMode,
    addressType,
    network: networkName,
    attempts,
    elapsedMs,
    ratePerSec: Math.round((attempts / elapsedMs) * 1000),
    expectedAttempts: validation.expectedAttempts,
  };
}
