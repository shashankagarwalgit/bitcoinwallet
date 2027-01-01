import { scrypt } from '@noble/hashes/scrypt.js';
import { ecb } from '@noble/ciphers/aes.js';
import bs58check from 'bs58check';
import { hash256 } from './algorithms.js';
import { ecc } from './ecc.js';
import { deriveAddressFromPubkey } from './addresses.js';
import { privateKeyToWif, parsePrivateKeyAnyFormat } from './keys.js';
import { constantTimeEqual, wipeBytes } from './security-core.js';
import { concatBytes, utf8ToBytes, bytesToHex } from './utils.js';

/**
 * BIP-38 Passphrase-Protected Private Key encryption (non-EC-multiplied: 0x0142).
 * Isomorphic: works identically in Node.js and browsers via @noble/hashes + @noble/ciphers.
 * Produces a 58-character Base58Check string beginning with "6P".
 *
 * @param {string | Uint8Array} privateKeyInput 32-byte Uint8Array, hex, WIF, or mini private key
 * @param {string} passphrase Encryption passphrase (NFC-normalized per BIP-38)
 * @param {object} [options]
 * @param {boolean} [options.compressed] Defaults to true (or inferred from WIF)
 * @param {string} [options.network='mainnet']
 * @returns {{ encrypted: string, address: string, compressed: boolean, network: string, addressHashHex: string }}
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

  const pub = ecc.pointFromScalar(priv, compressed);
  const addrInfo = deriveAddressFromPubkey(pub, compressed ? 'p2pkh' : 'p2pkh-uncompressed', network);
  const addressHash = hash256(utf8ToBytes(addrInfo.address)).slice(0, 4);

  const normalizedPass = utf8ToBytes(passphrase.normalize('NFC'));
  const derived = scrypt(normalizedPass, addressHash, { N: 16384, r: 8, p: 8, dkLen: 64 });
  const derivedHalf1 = derived.slice(0, 32);
  const derivedHalf2 = derived.slice(32, 64);

  const block1 = new Uint8Array(16);
  const block2 = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    block1[i] = priv[i] ^ derivedHalf1[i];
    block2[i] = priv[i + 16] ^ derivedHalf1[i + 16];
  }

  const block = concatBytes(block1, block2);
  const enc = ecb(derivedHalf2, { disablePadding: true }).encrypt(block);
  const enc1 = enc.slice(0, 16);
  const enc2 = enc.slice(16, 32);

  const flagByte = compressed ? 0xe0 : 0xc0;
  const payload = concatBytes(Uint8Array.of(0x01, 0x42, flagByte), addressHash, enc1, enc2);
  const encrypted = bs58check.encode(payload);

  wipeBytes(derived, derivedHalf1, derivedHalf2, block1, block2, block);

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
 * Isomorphic: works identically in Node.js and browsers.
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
  const encCombined = payload.slice(7, 39);

  const normalizedPass = utf8ToBytes(passphrase.normalize('NFC'));
  const derived = scrypt(normalizedPass, addressHash, { N: 16384, r: 8, p: 8, dkLen: 64 });
  const derivedHalf1 = derived.slice(0, 32);
  const derivedHalf2 = derived.slice(32, 64);

  const decCombined = ecb(derivedHalf2, { disablePadding: true }).decrypt(encCombined);
  const dec1 = decCombined.slice(0, 16);
  const dec2 = decCombined.slice(16, 32);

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
