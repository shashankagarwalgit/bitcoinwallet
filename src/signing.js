import { bitcoin, ecc } from './ecc.js';
import { hash256, sha256 } from './algorithms.js';
import { parsePrivateKeyAnyFormat } from './keys.js';
import { deriveAddressFromPubkey, inspectAddress } from './addresses.js';
import { getNetwork } from './networks.js';
import {
  bytesToBase64,
  base64ToBytes,
  bytesToHex,
  hexToBytes,
  concatBytes,
  utf8ToBytes,
  encodeVarInt,
} from './utils.js';

/**
 * Compute Bitcoin signed message digest:
 * HASH256(varint(len(prefix)) || prefix || varint(len(message)) || message)
 * where prefix = "\x18Bitcoin Signed Message:\n"
 * @param {string} message
 * @param {string} [networkName='mainnet']
 */
export function bitcoinMessageHash(message, networkName = 'mainnet') {
  const net = getNetwork(networkName);
  const prefixBytes = utf8ToBytes(net.messagePrefix);
  const msgBytes = utf8ToBytes(String(message));
  // Note: messagePrefix starts with 0x18 (24) which IS the length of "Bitcoin Signed Message:\n"
  const payload = concatBytes(
    prefixBytes,
    encodeVarInt(msgBytes.length),
    msgBytes,
  );
  return hash256(payload);
}

/**
 * Compute BIP-137 header byte for recoverable signature.
 * 27-30: P2PKH uncompressed
 * 31-34: P2PKH compressed
 * 35-38: SegWit P2SH-P2WPKH
 * 39-42: SegWit P2WPKH (Bech32)
 */
function bip137Header(recoveryId, mode) {
  if (mode === 'p2pkh-uncompressed') return 27 + recoveryId;
  if (mode === 'p2sh-p2wpkh') return 35 + recoveryId;
  if (mode === 'p2wpkh') return 39 + recoveryId;
  return 31 + recoveryId; // p2pkh compressed
}

function parseBip137Header(header) {
  if (header >= 27 && header <= 30) return { recoveryId: header - 27, compressed: false, mode: 'p2pkh-uncompressed' };
  if (header >= 31 && header <= 34) return { recoveryId: header - 31, compressed: true, mode: 'p2pkh' };
  if (header >= 35 && header <= 38) return { recoveryId: header - 35, compressed: true, mode: 'p2sh-p2wpkh' };
  if (header >= 39 && header <= 42) return { recoveryId: header - 39, compressed: true, mode: 'p2wpkh' };
  throw new Error(`Invalid BIP-137 signature header byte: ${header} (expected 27..42)`);
}

/**
 * Sign a UTF-8 message using Bitcoin Core / Electrum / BIP-137 recoverable ECDSA format.
 * Supports P2PKH (compressed & uncompressed), P2SH-P2WPKH, and P2WPKH.
 *
 * @param {string} message
 * @param {string | Uint8Array} privateKeyInput Hex, WIF, mini key, or 32-byte Uint8Array
 * @param {object} [options]
 * @param {string} [options.addressType='p2wpkh'] p2pkh | p2pkh-uncompressed | p2sh-p2wpkh | p2wpkh
 * @param {string} [options.network='mainnet']
 */
export function signBitcoinMessage(message, privateKeyInput, options = {}) {
  const parsed = typeof privateKeyInput === 'string'
    ? parsePrivateKeyAnyFormat(privateKeyInput, 'auto')
    : { privateKey: new Uint8Array(privateKeyInput), compressed: true };
  const networkName = options.network || parsed.network || 'mainnet';
  const mode = String(
    options.addressType || (parsed.compressed === false ? 'p2pkh-uncompressed' : 'p2wpkh'),
  ).toLowerCase();

  if (!['p2pkh', 'p2pkh-uncompressed', 'p2sh-p2wpkh', 'p2wpkh'].includes(mode)) {
    throw new Error('BIP-137 message signing supports: p2pkh, p2pkh-uncompressed, p2sh-p2wpkh, p2wpkh');
  }

  const compressed = mode !== 'p2pkh-uncompressed';
  const pubkey = ecc.pointFromScalar(parsed.privateKey, compressed);
  const addrInfo = deriveAddressFromPubkey(pubkey, mode, networkName);
  const digest = bitcoinMessageHash(message, networkName);

  const sigObj = ecc.signRecoverable(digest, parsed.privateKey);
  const header = bip137Header(sigObj.recoveryId, mode);
  const fullSig = concatBytes(Uint8Array.of(header), sigObj.signature);

  return {
    standard: 'BIP-137',
    network: getNetwork(networkName).name,
    addressType: mode,
    address: addrInfo.address,
    message,
    messageHashHex: bytesToHex(digest),
    signatureBase64: bytesToBase64(fullSig),
    signatureHex: bytesToHex(fullSig),
    headerByte: header,
    recoveryId: sigObj.recoveryId,
  };
}

/**
 * Verify a BIP-137 Base64 (or 65-byte hex) Bitcoin signed message against an address.
 * Handles both explicit BIP-137 headers (35-42) and generic Electrum/Core headers (31-34)
 * when verifying P2SH-P2WPKH or P2WPKH addresses.
 *
 * @param {string} message
 * @param {string} address
 * @param {string} signatureBase64OrHex
 * @param {string} [networkName='mainnet']
 */
export function verifyBitcoinMessage(message, address, signatureBase64OrHex, networkName) {
  try {
    const cleanAddr = String(address).trim();
    const addrMeta = inspectAddress(cleanAddr);
    if (!addrMeta.valid) {
      return { valid: false, reason: addrMeta.error };
    }
    const inferredNetwork = networkName
      || (addrMeta.network === 'mainnet' ? 'mainnet' : addrMeta.network.includes('regtest') ? 'regtest' : 'testnet');

    const cleanSig = String(signatureBase64OrHex).trim();
    const sigBytes = /^[0-9a-fA-F]{130}$/.test(cleanSig) ? hexToBytes(cleanSig) : base64ToBytes(cleanSig);
    if (sigBytes.length !== 65) {
      return { valid: false, reason: `Invalid signature length (${sigBytes.length}, expected 65 bytes)` };
    }

    const header = sigBytes[0];
    const sig64 = sigBytes.slice(1, 65);
    const { recoveryId, compressed, mode } = parseBip137Header(header);
    const digest = bitcoinMessageHash(message, inferredNetwork);

    const recoveredPub = ecc.recover(digest, sig64, recoveryId, compressed);
    if (!recoveredPub) {
      return { valid: false, reason: 'Failed to recover public key from signature' };
    }

    // Match the address format implied by header first, or also check address's actual type when header is 31-34 (Bitcoin Core / Electrum compatibility)
    const candidateModes = new Set([mode]);
    if (mode === 'p2pkh') {
      if (addrMeta.type === 'p2wpkh') candidateModes.add('p2wpkh');
      if (addrMeta.type.startsWith('p2sh')) candidateModes.add('p2sh-p2wpkh');
    }

    for (const candidate of candidateModes) {
      const derived = deriveAddressFromPubkey(recoveredPub, candidate, inferredNetwork);
      if (derived.address === cleanAddr) {
        return {
          valid: true,
          address: cleanAddr,
          matchedMode: candidate,
          headerMode: mode,
          recoveredPubkeyHex: bytesToHex(recoveredPub),
          messageHashHex: bytesToHex(digest),
        };
      }
    }

    const expected = deriveAddressFromPubkey(recoveredPub, mode, inferredNetwork).address;
    return {
      valid: false,
      reason: `Signature recovered address ${expected}, which does not match ${cleanAddr}`,
      recoveredAddress: expected,
      recoveredPubkeyHex: bytesToHex(recoveredPub),
    };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

/**
 * Sign a message (or raw 32-byte digest hex) with BIP-340 Schnorr (64-byte signature).
 * @param {string} messageOrHash
 * @param {string | Uint8Array} privateKeyInput
 * @param {{ isRawHash?: boolean }} [options]
 */
export function signSchnorrMessage(messageOrHash, privateKeyInput, options = {}) {
  const parsed = typeof privateKeyInput === 'string'
    ? parsePrivateKeyAnyFormat(privateKeyInput, 'auto')
    : { privateKey: new Uint8Array(privateKeyInput) };
  const digest = options.isRawHash ? hexToBytes(messageOrHash) : sha256(utf8ToBytes(String(messageOrHash)));
  if (digest.length !== 32) {
    throw new Error('Schnorr BIP-340 signing expects a 32-byte hash');
  }
  const sig = ecc.signSchnorr(digest, parsed.privateKey);
  const xOnlyPub = ecc.xOnlyPointFromScalar(parsed.privateKey);
  return {
    standard: 'BIP-340 Schnorr',
    messageHashHex: bytesToHex(digest),
    publicKeyXOnlyHex: bytesToHex(xOnlyPub),
    signatureHex: bytesToHex(sig),
    signatureBytes: sig.length,
  };
}

/**
 * Verify a BIP-340 Schnorr signature against a 32-byte x-only public key.
 * @param {string} messageOrHash
 * @param {string | Uint8Array} xOnlyPubkey
 * @param {string | Uint8Array} signature64
 * @param {{ isRawHash?: boolean }} [options]
 */
export function verifySchnorrMessage(messageOrHash, xOnlyPubkey, signature64, options = {}) {
  try {
    const digest = options.isRawHash ? hexToBytes(messageOrHash) : sha256(utf8ToBytes(String(messageOrHash)));
    const pub = typeof xOnlyPubkey === 'string' ? hexToBytes(xOnlyPubkey) : xOnlyPubkey;
    const sig = typeof signature64 === 'string' ? hexToBytes(signature64) : signature64;
    if (pub.length !== 32) return { valid: false, reason: 'x-only public key must be 32 bytes' };
    if (sig.length !== 64) return { valid: false, reason: 'Schnorr signature must be 64 bytes' };
    const valid = ecc.verifySchnorr(digest, pub, sig);
    return { valid, standard: 'BIP-340 Schnorr', messageHashHex: bytesToHex(digest) };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

/**
 * Sign a message (or raw 32-byte digest hex) with raw secp256k1 ECDSA (compact 64B + DER).
 */
export function signEcdsaMessage(messageOrHash, privateKeyInput, options = {}) {
  const parsed = typeof privateKeyInput === 'string'
    ? parsePrivateKeyAnyFormat(privateKeyInput, 'auto')
    : { privateKey: new Uint8Array(privateKeyInput) };
  const digest = options.isRawHash ? hexToBytes(messageOrHash) : sha256(utf8ToBytes(String(messageOrHash)));
  if (digest.length !== 32) throw new Error('ECDSA signing expects a 32-byte hash');
  const compact = ecc.sign(digest, parsed.privateKey);
  const der = bitcoin.script.signature.encode(compact, bitcoin.Transaction.SIGHASH_ALL).slice(0, -1);
  const pub = ecc.pointFromScalar(parsed.privateKey, true);
  return {
    standard: 'ECDSA (secp256k1, low-S)',
    messageHashHex: bytesToHex(digest),
    publicKeyCompressedHex: bytesToHex(pub),
    signatureCompactHex: bytesToHex(compact),
    signatureDerHex: bytesToHex(der),
  };
}

/**
 * Verify a raw secp256k1 ECDSA signature (64-byte compact hex).
 */
export function verifyEcdsaMessage(messageOrHash, pubkeyHex, signatureCompactHex, options = {}) {
  try {
    const digest = options.isRawHash ? hexToBytes(messageOrHash) : sha256(utf8ToBytes(String(messageOrHash)));
    const pub = hexToBytes(pubkeyHex);
    const sig = hexToBytes(signatureCompactHex);
    const valid = ecc.verify(digest, pub, sig);
    return { valid, standard: 'ECDSA (secp256k1)', messageHashHex: bytesToHex(digest) };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}
