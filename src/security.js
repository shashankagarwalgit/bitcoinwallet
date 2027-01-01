import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { concatBytes, utf8ToBytes, equalBytes } from './utils.js';

/**
 * Best-effort zeroization of sensitive byte arrays in memory.
 * Note: JavaScript GC may retain immutable string copies, so prefer Uint8Array for secrets.
 * @param {...(Uint8Array | Buffer | null | undefined)} buffers
 */
export function wipeBytes(...buffers) {
  for (const buf of buffers) {
    if (buf && typeof buf.fill === 'function') {
      buf.fill(0);
    }
  }
}

/**
 * Constant-time comparison of two equal-or-different-length byte arrays.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  try {
    return timingSafeEqual(a, b);
  } catch {
    return equalBytes(a, b);
  }
}

/**
 * Estimate Shannon entropy in bits for a string (e.g., user dice rolls, passphrase, custom text).
 * @param {string} input
 * @returns {{ bits: number, bitsPerChar: number, uniqueChars: number, rating: string }}
 */
export function estimateEntropy(input) {
  if (!input || typeof input !== 'string') {
    return { bits: 0, bitsPerChar: 0, uniqueChars: 0, rating: 'empty' };
  }
  const counts = new Map();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  const len = input.length;
  let shannon = 0;
  for (const count of counts.values()) {
    const p = count / len;
    shannon -= p * Math.log2(p);
  }
  const bits = Math.floor(shannon * len);
  let rating = 'very weak';
  if (bits >= 256) rating = 'excellent (256+ bits)';
  else if (bits >= 128) rating = 'strong (128+ bits)';
  else if (bits >= 80) rating = 'moderate';
  else if (bits >= 40) rating = 'weak';
  return {
    bits,
    bitsPerChar: Number(shannon.toFixed(2)),
    uniqueChars: counts.size,
    rating,
  };
}

/**
 * Generate cryptographically secure random bytes, optionally mixed with user-supplied entropy.
 * Mixing ALWAYS combines Node's CSPRNG with user entropy via SHA-256 so weak user input
 * can never reduce security below CSPRNG strength.
 *
 * @param {number} byteLength Number of bytes (e.g. 16, 20, 24, 28, 32)
 * @param {string} [extraEntropy] Optional extra entropy string (dice rolls, coin flips, text)
 * @returns {Uint8Array}
 */
export function secureRandomBytes(byteLength, extraEntropy) {
  if (!Number.isInteger(byteLength) || byteLength < 1 || byteLength > 64) {
    throw new Error('byteLength must be an integer between 1 and 64');
  }
  const osRand = new Uint8Array(randomBytes(Math.max(byteLength, 32)));
  if (!extraEntropy || String(extraEntropy).length === 0) {
    return osRand.slice(0, byteLength);
  }
  const hash = createHash('sha256');
  hash.update(osRand);
  hash.update(utf8ToBytes('|btc-wallet-entropy-mix|'));
  hash.update(utf8ToBytes(String(extraEntropy)));
  const digest = new Uint8Array(hash.digest());
  if (byteLength <= 32) {
    wipeBytes(osRand);
    return digest.slice(0, byteLength);
  }
  // Extend deterministically via counter mode if > 32 bytes requested
  const hash2 = createHash('sha256');
  hash2.update(osRand);
  hash2.update(digest);
  hash2.update(utf8ToBytes('|ext|'));
  const out = concatBytes(digest, new Uint8Array(hash2.digest())).slice(0, byteLength);
  wipeBytes(osRand);
  return out;
}

/**
 * Extract entropy bytes strictly from physical dice rolls (1-6) or coin flips (0/1, H/T).
 * Used for air-gapped verifiable mnemonic generation.
 *
 * @param {string} rolls
 * @param {'dice' | 'coin' | 'hex'} mode
 * @param {number} [targetBytes=32]
 * @returns {{ entropy: Uint8Array, sourceBits: number, rollsUsed: number, warning: string | null }}
 */
export function entropyFromPhysicalInput(rolls, mode = 'dice', targetBytes = 32) {
  if (![16, 20, 24, 28, 32].includes(targetBytes)) {
    throw new Error('targetBytes must be one of 16, 20, 24, 28, 32');
  }
  const clean = String(rolls || '').trim().replace(/[\s,_-]+/g, '');
  if (!clean) {
    throw new Error('No physical entropy input provided');
  }
  let sourceBits = 0;
  let normalized = '';

  if (mode === 'dice') {
    if (!/^[1-6]+$/.test(clean)) {
      throw new Error('Dice mode accepts only digits 1 through 6');
    }
    normalized = clean;
    sourceBits = Math.floor(clean.length * Math.log2(6));
  } else if (mode === 'coin') {
    const upper = clean.toUpperCase();
    if (!/^[01HT]+$/.test(upper)) {
      throw new Error('Coin mode accepts only 0, 1, H, or T');
    }
    normalized = upper.replace(/H/g, '1').replace(/T/g, '0');
    sourceBits = normalized.length;
  } else if (mode === 'hex') {
    if (!/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error('Hex mode accepts only hexadecimal characters (0-9, a-f)');
    }
    normalized = clean.toLowerCase();
    sourceBits = normalized.length * 4;
  } else {
    throw new Error(`Unsupported entropy mode: ${mode}`);
  }

  const requiredBits = targetBytes * 8;
  const warning =
    sourceBits < requiredBits
      ? `Input provides ~${sourceBits} bits of entropy, below the recommended ${requiredBits} bits (${mode === 'dice' ? Math.ceil(requiredBits / Math.log2(6)) + ' dice rolls' : mode === 'coin' ? requiredBits + ' coin flips' : requiredBits / 4 + ' hex chars'}).`
      : null;

  // Standard Coldcard-compatible SHA-256 hash of normalized dice/coin string for 32 bytes (or truncated for shorter)
  const digest = new Uint8Array(createHash('sha256').update(utf8ToBytes(normalized)).digest());
  return {
    entropy: digest.slice(0, targetBytes),
    sourceBits,
    rollsUsed: normalized.length,
    warning,
  };
}

/**
 * Safely write a file with restrictive permissions (0600 on POSIX) and optional overwrite guard.
 * @param {string} filePath
 * @param {string | Uint8Array} content
 * @param {{ force?: boolean }} [options]
 */
export function writeSecretFile(filePath, content, options = {}) {
  const resolved = path.resolve(filePath);
  if (fs.existsSync(resolved) && !options.force) {
    throw new Error(`Refusing to overwrite existing file: ${resolved} (pass force/overwrite flag to replace)`);
  }
  const dir = path.dirname(resolved);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.writeFileSync(resolved, content, { mode: 0o600 });
  return resolved;
}

/**
 * Generate a human-readable password strength assessment for backup encryption / BIP-38 passphrases.
 * @param {string} password
 * @returns {{ score: number, label: string, entropyBits: number, warnings: string[] }}
 */
export function assessPasswordStrength(password) {
  const warnings = [];
  if (!password) {
    return { score: 0, label: 'empty', entropyBits: 0, warnings: ['Password is required'] };
  }
  const ent = estimateEntropy(password);
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 33;
  const estBits = Math.floor(password.length * Math.log2(Math.max(pool, 1)));
  if (password.length < 10) warnings.push('Use at least 10-16 characters (or a multi-word passphrase).');
  if (/(.)\1{3,}/.test(password)) warnings.push('Avoid repeated characters.');
  if (/^(password|123456|qwerty|bitcoin|satoshi)/i.test(password)) {
    warnings.push('Avoid common or predictable words.');
  }
  let score = 1;
  let label = 'weak';
  if (estBits >= 100 && password.length >= 14) {
    score = 4;
    label = 'very strong';
  } else if (estBits >= 72 && password.length >= 12) {
    score = 3;
    label = 'strong';
  } else if (estBits >= 48 && password.length >= 8) {
    score = 2;
    label = 'fair';
  }
  return { score, label, entropyBits: Math.min(estBits, ent.bits * 2 + 16), warnings };
}
