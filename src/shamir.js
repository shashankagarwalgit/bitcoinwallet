import { sha256 } from './algorithms.js';
import { secureRandomBytes } from './security-core.js';
import { bytesToHex, hexToBytes, utf8ToBytes, bytesToUtf8 } from './utils.js';

/**
 * GF(256) arithmetic using AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
 * Used for Shamir's Secret Sharing (distinct from SLIP-0039).
 */

const EXP_TABLE = new Uint8Array(512);
const LOG_TABLE = new Uint8Array(256);

(function initGaloisTables() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP_TABLE[i] = x;
    LOG_TABLE[x] = i;
    // Multiply by generator 0x03 in GF(2^8) mod 0x11b (primitive element of GF(256))
    const x2 = (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x = x2 ^ x;
  }
  for (let i = 255; i < 512; i++) {
    EXP_TABLE[i] = EXP_TABLE[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP_TABLE[LOG_TABLE[a] + LOG_TABLE[b]];
}

function gfDiv(a, b) {
  if (b === 0) throw new Error('Division by zero in GF(256)');
  if (a === 0) return 0;
  return EXP_TABLE[(LOG_TABLE[a] - LOG_TABLE[b] + 255) % 255];
}

function evalPolynomial(coeffs, x) {
  // Horner's method in GF(256)
  let acc = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    acc = gfMul(acc, x) ^ coeffs[i];
  }
  return acc;
}

function lagrangeInterpolateAtZero(points) {
  let secret = 0;
  const k = points.length;
  for (let i = 0; i < k; i++) {
    const xi = points[i].x;
    const yi = points[i].y;
    let num = 1;
    let den = 1;
    for (let j = 0; j < k; j++) {
      if (i === j) continue;
      const xj = points[j].x;
      num = gfMul(num, xj);
      den = gfMul(den, xi ^ xj);
    }
    const basis = gfDiv(num, den);
    secret ^= gfMul(yi, basis);
  }
  return secret;
}

function shareChecksum(payload) {
  return bytesToHex(sha256(utf8ToBytes(payload)).slice(0, 4));
}

/**
 * Split a secret (UTF-8 string such as mnemonic/WIF or raw bytes) into N Shamir shares
 * where any M shares reconstruct the original secret exactly.
 *
 * Share format: BSM1-<threshold>-<total>-<index>-<dataHex>-<checksum8>
 *
 * @param {string | Uint8Array} secret
 * @param {number} threshold M (minimum shares required to recover, >= 2)
 * @param {number} totalShares N (total shares generated, M <= N <= 255)
 * @param {{ encoding?: 'utf8' | 'hex' }} [options]
 */
export function splitSecret(secret, threshold, totalShares, options = {}) {
  const m = Number(threshold);
  const n = Number(totalShares);
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 2 || n < m || n > 255) {
    throw new Error('Shamir threshold M and total N must satisfy 2 <= M <= N <= 255');
  }

  let secretBytes;
  if (secret instanceof Uint8Array) {
    secretBytes = secret;
  } else if (options.encoding === 'hex') {
    secretBytes = hexToBytes(secret);
  } else {
    secretBytes = utf8ToBytes(String(secret));
  }

  if (secretBytes.length === 0) {
    throw new Error('Cannot split an empty secret');
  }

  // Generate a random degree-(m-1) polynomial for each secret byte
  const shareBuffers = Array.from({ length: n }, () => new Uint8Array(secretBytes.length));
  const coeffs = new Uint8Array(m);

  for (let byteIdx = 0; byteIdx < secretBytes.length; byteIdx++) {
    coeffs[0] = secretBytes[byteIdx];
    const randCoeffs = secureRandomBytes(m - 1);
    // Guarantee non-zero highest coefficient? Not strictly required for security; random in [0..255] is uniform.
    coeffs.set(randCoeffs, 1);
    for (let s = 0; s < n; s++) {
      shareBuffers[s][byteIdx] = evalPolynomial(coeffs, s + 1); // x = 1..N (never 0)
    }
  }
  coeffs.fill(0);

  const secretId = bytesToHex(sha256(secretBytes).slice(0, 2)); // short fingerprint to avoid mixing unrelated sets
  const shares = shareBuffers.map((buf, idx) => {
    const shareIndex = idx + 1;
    const body = `BSM1-${m}-${n}-${shareIndex}-${secretId}-${bytesToHex(buf)}`;
    const checksum = shareChecksum(body);
    return `${body}-${checksum}`;
  });

  return {
    scheme: 'Shamir Secret Sharing over GF(256) (poly 0x11b, non-SLIP39)',
    threshold: m,
    totalShares: n,
    secretId,
    secretBytesLength: secretBytes.length,
    shares,
  };
}

/**
 * Parse and validate a single formatted Shamir share string.
 * @param {string} shareStr
 */
export function parseShare(shareStr) {
  const clean = String(shareStr || '').trim();
  const parts = clean.split('-');
  if (parts.length !== 7 || parts[0] !== 'BSM1') {
    throw new Error('Invalid share format. Expected BSM1-<m>-<n>-<index>-<id>-<hex>-<checksum>');
  }
  const [, mStr, nStr, idxStr, secretId, dataHex, checksum] = parts;
  const body = parts.slice(0, 6).join('-');
  const expected = shareChecksum(body);
  if (checksum.toLowerCase() !== expected.toLowerCase()) {
    throw new Error(`Share #${idxStr} failed checksum verification (possible typo or corruption)`);
  }
  const threshold = Number(mStr);
  const totalShares = Number(nStr);
  const index = Number(idxStr);
  if (!Number.isInteger(threshold) || !Number.isInteger(totalShares) || !Number.isInteger(index) || index < 1 || index > totalShares) {
    throw new Error('Share header contains invalid threshold/total/index metadata');
  }
  return {
    threshold,
    totalShares,
    index,
    secretId,
    data: hexToBytes(dataHex),
    raw: clean,
  };
}

/**
 * Reconstruct a secret from M or more valid Shamir shares.
 * @param {string[]} shareStrings
 * @param {{ as?: 'utf8' | 'hex' | 'bytes' }} [options]
 */
export function reconstructSecret(shareStrings, options = {}) {
  if (!Array.isArray(shareStrings) || shareStrings.length < 2) {
    throw new Error('At least 2 shares are required to reconstruct a secret');
  }
  const parsed = shareStrings.map(parseShare);
  const { threshold, totalShares, secretId } = parsed[0];
  const byteLen = parsed[0].data.length;

  const seenIndices = new Set();
  for (const s of parsed) {
    if (s.secretId !== secretId || s.threshold !== threshold || s.totalShares !== totalShares || s.data.length !== byteLen) {
      throw new Error('Shares do not belong to the same split set (mismatched id, threshold, or length)');
    }
    if (seenIndices.has(s.index)) {
      throw new Error(`Duplicate share index #${s.index} provided`);
    }
    seenIndices.add(s.index);
  }

  if (parsed.length < threshold) {
    throw new Error(`Insufficient shares: provided ${parsed.length}, need at least ${threshold} (of ${totalShares})`);
  }

  const used = parsed.slice(0, threshold);
  const recovered = new Uint8Array(byteLen);
  for (let byteIdx = 0; byteIdx < byteLen; byteIdx++) {
    const points = used.map((s) => ({ x: s.index, y: s.data[byteIdx] }));
    recovered[byteIdx] = lagrangeInterpolateAtZero(points);
  }

  // Verify fingerprint consistency
  const recoveredId = bytesToHex(sha256(recovered).slice(0, 2));
  if (recoveredId !== secretId) {
    throw new Error('Reconstructed secret failed ID verification (shares may be tampered or inconsistent)');
  }

  const mode = options.as || 'utf8';
  return {
    secret: mode === 'bytes' ? recovered : mode === 'hex' ? bytesToHex(recovered) : bytesToUtf8(recovered),
    secretHex: bytesToHex(recovered),
    secretId,
    threshold,
    totalShares,
    sharesUsed: used.map((s) => s.index),
  };
}
