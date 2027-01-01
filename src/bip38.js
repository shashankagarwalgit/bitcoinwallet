import { createCipheriv, createDecipheriv, scryptSync } from 'node:crypto';
import bs58check from 'bs58check';
import { hash256 } from './algorithms.js';
import { ecc } from './ecc.js';
import { deriveAddressFromPubkey } from './addresses.js';
import { privateKeyToWif, parsePrivateKeyAnyFormat } from './keys.js';
import { constantTimeEqual, wipeBytes } from './security.js';
import { concatBytes, utf8ToBytes, bytesToHex } from './utils.js';

/**
 * BIP-38 Passphrase-Protected Private Key encryption (non-EC-multiplied: 0x0142).
 * Produces a 58-character Base58Check string beginning with "6P".
 *
 * @param {string | Uint8Array} privateKeyInput 32-byte Uint8Array, hex, WIF, or mini private key
 * @param {string} passphrase Encryption passphrase (NFC-normalized per BIP-38)
 * @param {object} [options]
 * @param {boolean} [options.compressed] Defaults to true (or inferred from WIF)
 * @param {string} [options.network='mainnet'] Used for address hash salt (mainnet legacy P2PKH per BIP-38)
 * @returns {{ encrypted: string, address: string, compressed: boolean, addressHashHex: string }}
 */
export function encryptBip38(privateKeyInput, passphrase, options = {}) {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('BIP-38 encryption requires a non-empty passphrase');
  }
  const parsed = typeof privateKeyInput === 'string'
    ? parsePrivateKeyAnyFormat(privateKeyInput, 'auto')
    : { privateKey: new Uint8Array(privateKeyInput), compressed: true };
  const priv = parsed.privateKey;
  const compressed = options.compressed !== undefined ? Boolean(options.compressed) : (parsed.compressed ?? true);
  const network = options.network || parsed.network || 'mainnet';

  // Compute legacy P2PKH address for BIP-38 addresshash salt
  const pub = ecc.pointFromScalar(priv, compressed);
  const addrInfo = deriveAddressFromPubkey(pub, compressed ? 'p2pkh' : 'p2pkh-uncompressed', network);
  const addressHash = hash256(utf8ToBytes(addrInfo.address)).slice(0, 4);

  const normalizedPass = utf8ToBytes(passphrase.normalize('NFC'));
  // BIP-38 scrypt parameters: N=16384, r=8, p=8, dkLen=64
  const derived = new Uint8Array(
    scryptSync(normalizedPass, addressHash, 64, {
      N: 16384,
      r: 8,
      p: 8,
      maxmem: 64 * 1024 * 1024,
    }),
  );
  const derivedHalf1 = derived.slice(0, 32);
  const derivedHalf2 = derived.slice(32, 64);

  const block1 = new Uint8Array(16);
  const block2 = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    block1[i] = priv[i] ^ derivedHalf1[i];
    block2[i] = priv[i + 16] ^ derivedHalf1[i + 16];
  }

  const cipher1 = createCipheriv('aes-256-ecb', derivedHalf2, null);
  cipher1.setAutoPadding(false);
  const enc1 = concatBytes(new Uint8Array(cipher1.update(block1)), new Uint8Array(cipher1.final()));

  const cipher2 = createCipheriv('aes-256-ecb', derivedHalf2, null);
  cipher2.setAutoPadding(false);
  const enc2 = concatBytes(new Uint8Array(cipher2.update(block2)), new Uint8Array(cipher2.final()));

  const flagByte = compressed ? 0xe0 : 0xc0;
  const payload = concatBytes(Uint8Array.of(0x01, 0x42, flagByte), addressHash, enc1, enc2);
  const encrypted = bs58check.encode(payload);

  wipeBytes(derived, derivedHalf1, derivedHalf2, block1, block2);

  return {
    encrypted,
    address: addrInfo.address,
    compressed,
    network,
    addressHashHex: bytesToHex(addressHash),
  };
}

/**
 * BIP-38 Passphrase-Protected Private Key decryption (non-EC-multiplied: 0x0142).
 *
 * @param {string} encryptedBip38 String starting with "6P..."
 * @param {string} passphrase
 * @param {string} [network='mainnet']
 * @returns {{ privateKey: Uint8Array, privateKeyHex: string, wif: string, compressed: boolean, address: string, network: string }}
 */
export function decryptBip38(encryptedBip38, passphrase, network = 'mainnet') {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('BIP-38 decryption requires a passphrase');
  }
  const clean = String(encryptedBip38).trim();
  const payload = bs58check.decode(clean);
  if (payload.length !== 39) {
    throw new Error(`Invalid BIP-38 payload length (${payload.length}, expected 39 bytes)`);
  }
  if (payload[0] !== 0x01 || payload[1] !== 0x42) {
    if (payload[0] === 0x01 && payload[1] === 0x43) {
      throw new Error('BIP-38 EC-multiplied keys (0x0143) are not supported; only non-EC-multiplied (0x0142) keys are supported.');
    }
    throw new Error('Invalid BIP-38 header bytes');
  }

  const flagByte = payload[2];
  const compressed = (flagByte & 0x20) !== 0;
  const addressHash = payload.slice(3, 7);
  const enc1 = payload.slice(7, 23);
  const enc2 = payload.slice(23, 39);

  const normalizedPass = utf8ToBytes(passphrase.normalize('NFC'));
  const derived = new Uint8Array(
    scryptSync(normalizedPass, addressHash, 64, {
      N: 16384,
      r: 8,
      p: 8,
      maxmem: 64 * 1024 * 1024,
    }),
  );
  const derivedHalf1 = derived.slice(0, 32);
  const derivedHalf2 = derived.slice(32, 64);

  const decipher1 = createDecipheriv('aes-256-ecb', derivedHalf2, null);
  decipher1.setAutoPadding(false);
  const dec1 = concatBytes(new Uint8Array(decipher1.update(enc1)), new Uint8Array(decipher1.final()));

  const decipher2 = createDecipheriv('aes-256-ecb', derivedHalf2, null);
  decipher2.setAutoPadding(false);
  const dec2 = concatBytes(new Uint8Array(decipher2.update(enc2)), new Uint8Array(decipher2.final()));

  const priv = new Uint8Array(32);
  for (let i = 0; i < 16; i++) {
    priv[i] = dec1[i] ^ derivedHalf1[i];
    priv[i + 16] = dec2[i] ^ derivedHalf1[i + 16];
  }

  wipeBytes(derived, derivedHalf1, derivedHalf2, dec1, dec2);

  if (!ecc.isPrivate(priv)) {
    throw new Error('Wrong BIP-38 passphrase (decoded scalar invalid)');
  }

  const pub = ecc.pointFromScalar(priv, compressed);
  const addrInfo = deriveAddressFromPubkey(pub, compressed ? 'p2pkh' : 'p2pkh-uncompressed', network);
  const computedHash = hash256(utf8ToBytes(addrInfo.address)).slice(0, 4);

  if (!constantTimeEqual(addressHash, computedHash)) {
    wipeBytes(priv);
    throw new Error('Wrong BIP-38 passphrase or network mismatch (address checksum mismatch)');
  }

  return {
    privateKey: priv,
    privateKeyHex: bytesToHex(priv),
    wif: privateKeyToWif(priv, network, compressed),
    compressed,
    address: addrInfo.address,
    network,
  };
}
