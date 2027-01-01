/**
 * Core byte/encoding utilities, BIP-380 descriptor checksum, and CLI formatting.
 * Uses plain Uint8Array throughout to match bitcoinjs-lib v7, bip32 v5, ecpair v3, and @scure/bip39 v2.
 */

const HEX_CHARS = '0123456789abcdef';

/**
 * Convert any Buffer/Uint8Array/ArrayLike to a plain Uint8Array.
 * @param {Uint8Array | ArrayBuffer | number[]} input
 * @returns {Uint8Array}
 */
export function toBytes(input) {
  if (input instanceof Uint8Array) {
    // Convert Buffer to plain Uint8Array slice view without copying unless needed
    return input.constructor === Uint8Array
      ? input
      : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (Array.isArray(input)) {
    return Uint8Array.from(input);
  }
  throw new TypeError('Expected Uint8Array, ArrayBuffer, or byte array');
}

/**
 * Convert bytes to lowercase hex string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  const b = toBytes(bytes);
  let out = '';
  for (let i = 0; i < b.length; i++) {
    const v = b[i];
    out += HEX_CHARS[v >>> 4] + HEX_CHARS[v & 0x0f];
  }
  return out;
}

/**
 * Convert hex string (with optional 0x prefix and whitespace) to Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  if (typeof hex !== 'string') {
    throw new TypeError('Expected hex string');
  }
  const clean = hex.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0) {
    throw new Error('Hex string must have an even number of characters');
  }
  if (!/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Hex string contains invalid characters');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Encode UTF-8 string to Uint8Array.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function utf8ToBytes(str) {
  return new TextEncoder().encode(str);
}

/**
 * Decode Uint8Array to UTF-8 string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToUtf8(bytes) {
  return new TextDecoder().decode(toBytes(bytes));
}

/**
 * Convert bytes to Base64 string (isomorphic: works in Node.js and browsers).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  const b = toBytes(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < b.length; i += chunkSize) {
    binary += String.fromCharCode(...b.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/**
 * Convert Base64 string to Uint8Array (isomorphic: works in Node.js and browsers).
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function base64ToBytes(b64) {
  const binary = atob(String(b64).trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Convert bytes to binary bitstring (e.g., 256 chars of '0'/'1').
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBinary(bytes) {
  const b = toBytes(bytes);
  let out = '';
  for (let i = 0; i < b.length; i++) {
    out += b[i].toString(2).padStart(8, '0');
  }
  return out;
}

/**
 * Convert binary bitstring to Uint8Array.
 * @param {string} bin
 * @returns {Uint8Array}
 */
export function binaryToBytes(bin) {
  const clean = bin.replace(/[\s_]+/g, '');
  if (!/^[01]+$/.test(clean) || clean.length % 8 !== 0) {
    throw new Error('Binary string must contain only 0/1 bits with length divisible by 8');
  }
  const out = new Uint8Array(clean.length / 8);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 8, i * 8 + 8), 2);
  }
  return out;
}

/**
 * Convert big-endian bytes to BigInt.
 * @param {Uint8Array} bytes
 * @returns {bigint}
 */
export function bytesToBigInt(bytes) {
  const hex = bytesToHex(bytes);
  return hex.length ? BigInt('0x' + hex) : 0n;
}

/**
 * Convert non-negative BigInt to fixed-length big-endian Uint8Array.
 * @param {bigint} num
 * @param {number} length
 * @returns {Uint8Array}
 */
export function bigIntToBytes(num, length) {
  if (num < 0n) throw new Error('Expected non-negative BigInt');
  const hex = num.toString(16);
  if (hex.length > length * 2) {
    throw new Error(`Value exceeds ${length} bytes`);
  }
  return hexToBytes(hex.padStart(length * 2, '0'));
}

/**
 * Concatenate multiple Uint8Arrays into a single new Uint8Array.
 * @param {...Uint8Array} arrays
 * @returns {Uint8Array}
 */
export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

/**
 * Constant-length byte equality check.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Lexicographical comparison of two byte arrays (used for BIP-67 sorting).
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {number}
 */
export function compareBytes(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/**
 * Write uint32 big-endian.
 * @param {number} value
 * @returns {Uint8Array}
 */
export function uint32BE(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, false);
  return out;
}

/**
 * Write uint32 little-endian.
 * @param {number} value
 * @returns {Uint8Array}
 */
export function uint32LE(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, true);
  return out;
}

/**
 * Read uint32 big-endian.
 * @param {Uint8Array} bytes
 * @param {number} [offset=0]
 * @returns {number}
 */
export function readUint32BE(bytes, offset = 0) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
}

/**
 * Encode Bitcoin CompactSize varint.
 * @param {number} n
 * @returns {Uint8Array}
 */
export function encodeVarInt(n) {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error('VarInt requires non-negative integer');
  }
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, (n >>> 8) & 0xff);
  if (n <= 0xffffffff) {
    return Uint8Array.of(0xfe, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff);
  }
  const big = BigInt(n);
  const out = new Uint8Array(9);
  out[0] = 0xff;
  const view = new DataView(out.buffer);
  view.setBigUint64(1, big, true);
  return out;
}

/**
 * Check if a value looks like valid hex of optional expected byte length.
 * @param {string} str
 * @param {number} [byteLength]
 * @returns {boolean}
 */
export function isHex(str, byteLength) {
  if (typeof str !== 'string') return false;
  const clean = str.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2 !== 0) return false;
  if (byteLength !== undefined) return clean.length === byteLength * 2;
  return clean.length > 0;
}

// ---------- BIP-380 Output Descriptor Checksum ----------

const DESCRIPTOR_INPUT_CHARSET =
  '0123456789()[],' + "'/*abcdefgh@:$%{}" + 'IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~' + 'ijklmnopqrstuvwxyzABCDEFGH`#"' + '\\ ';
const DESCRIPTOR_CHECKSUM_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const DESCRIPTOR_GENERATOR = [0xf5dee51989n, 0xa9fdca3312n, 0x1bab10e32dn, 0x3706b1677an, 0x644d626ffdn];

function descriptorPolymod(values) {
  let c = 1n;
  for (const v of values) {
    const c0 = c >> 35n;
    c = ((c & 0x7ffffffffn) << 5n) ^ BigInt(v);
    if (c0 & 1n) c ^= DESCRIPTOR_GENERATOR[0];
    if (c0 & 2n) c ^= DESCRIPTOR_GENERATOR[1];
    if (c0 & 4n) c ^= DESCRIPTOR_GENERATOR[2];
    if (c0 & 8n) c ^= DESCRIPTOR_GENERATOR[3];
    if (c0 & 16n) c ^= DESCRIPTOR_GENERATOR[4];
  }
  return c;
}

function descriptorExpand(str) {
  const groups = [];
  const symbols = [];
  for (const ch of str) {
    const pos = DESCRIPTOR_INPUT_CHARSET.indexOf(ch);
    if (pos === -1) return null;
    symbols.push(pos & 31);
    groups.push(pos >> 5);
    if (groups.length === 3) {
      symbols.push(groups[0] * 9 + groups[1] * 3 + groups[2]);
      groups.length = 0;
    }
  }
  if (groups.length === 1) {
    symbols.push(groups[0]);
  } else if (groups.length === 2) {
    symbols.push(groups[0] * 3 + groups[1]);
  }
  return symbols;
}

/**
 * Compute 8-character BIP-380 output descriptor checksum.
 * @param {string} descriptor Descriptor string without trailing #checksum
 * @returns {string}
 */
export function computeDescriptorChecksum(descriptor) {
  const base = descriptor.includes('#') ? descriptor.slice(0, descriptor.lastIndexOf('#')) : descriptor;
  const symbols = descriptorExpand(base);
  if (!symbols) {
    throw new Error('Descriptor contains characters outside BIP-380 allowed charset');
  }
  const polymod = descriptorPolymod([...symbols, 0, 0, 0, 0, 0, 0, 0, 0]) ^ 1n;
  let checksum = '';
  for (let i = 0; i < 8; i++) {
    checksum += DESCRIPTOR_CHECKSUM_CHARSET[Number((polymod >> BigInt(5 * (7 - i))) & 31n)];
  }
  return checksum;
}

/**
 * Append BIP-380 checksum to an output descriptor.
 * @param {string} descriptor
 * @returns {string}
 */
export function addDescriptorChecksum(descriptor) {
  const base = descriptor.includes('#') ? descriptor.slice(0, descriptor.lastIndexOf('#')) : descriptor;
  return `${base}#${computeDescriptorChecksum(base)}`;
}

/**
 * Verify a BIP-380 descriptor checksum.
 * @param {string} descriptor
 * @returns {{ valid: boolean, hasChecksum: boolean, expected?: string, actual?: string, body: string }}
 */
export function verifyDescriptorChecksum(descriptor) {
  const hashIdx = descriptor.lastIndexOf('#');
  if (hashIdx === -1) {
    return { valid: false, hasChecksum: false, body: descriptor };
  }
  const body = descriptor.slice(0, hashIdx);
  const actual = descriptor.slice(hashIdx + 1);
  if (actual.length !== 8) {
    return { valid: false, hasChecksum: true, actual, body };
  }
  const expected = computeDescriptorChecksum(body);
  return { valid: expected === actual, hasChecksum: true, expected, actual, body };
}

/**
 * Escape HTML special characters safely.
 * @param {string} str
 * @returns {string}
 */
export function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Minimal ANSI color helper respecting NO_COLOR and TTY detection.
 */
const useColor =
  typeof process !== 'undefined' &&
  Boolean(process.env) &&
  !process.env.NO_COLOR &&
  Boolean(process.stdout?.isTTY);
const wrapAnsi = (code, s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : String(s));

export const c = {
  bold: (s) => wrapAnsi('1', s),
  dim: (s) => wrapAnsi('2', s),
  red: (s) => wrapAnsi('31', s),
  green: (s) => wrapAnsi('32', s),
  yellow: (s) => wrapAnsi('33', s),
  blue: (s) => wrapAnsi('34', s),
  magenta: (s) => wrapAnsi('35', s),
  cyan: (s) => wrapAnsi('36', s),
  orange: (s) => wrapAnsi('38;5;208', s),
  gray: (s) => wrapAnsi('90', s),
};

/**
 * Mask a secret string for safe display (keeps small prefix/suffix).
 * @param {string} str
 * @param {number} [keep=6]
 * @returns {string}
 */
export function maskSecret(str, keep = 6) {
  if (!str || str.length <= keep * 2 + 4) return '••••••••••••••••';
  return `${str.slice(0, keep)}••••••••••••${str.slice(-keep)}`;
}
