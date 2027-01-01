import { sha256 as nobleSha256, sha512 as nobleSha512 } from '@noble/hashes/sha2.js';
import { ripemd160 as nobleRipemd160 } from '@noble/hashes/legacy.js';
import { hmac } from '@noble/hashes/hmac.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import bs58 from 'bs58';
import bs58check from 'bs58check';
import { bech32, bech32m } from 'bech32';
import { ecc, SECP256K1_PARAMS } from './ecc.js';
import {
  toBytes,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
  concatBytes,
  computeDescriptorChecksum,
  verifyDescriptorChecksum,
} from './utils.js';

/**
 * Normalize input as bytes given 'hex' | 'utf8' | 'bytes'.
 * @param {string | Uint8Array} data
 * @param {'hex' | 'utf8' | 'auto'} [encoding='utf8']
 * @returns {Uint8Array}
 */
function parseInputBytes(data, encoding = 'utf8') {
  if (data instanceof Uint8Array) return toBytes(data);
  if (typeof data !== 'string') throw new TypeError('Input must be string or Uint8Array');
  if (encoding === 'hex') return hexToBytes(data);
  if (encoding === 'auto') {
    const clean = data.trim().replace(/^0x/i, '');
    if (clean.length > 0 && clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean)) {
      return hexToBytes(clean);
    }
  }
  return utf8ToBytes(data);
}

/** SHA-256 (isomorphic) */
export function sha256(data) {
  return nobleSha256(toBytes(data));
}

/** Double SHA-256 (HASH256, isomorphic) */
export function hash256(data) {
  return nobleSha256(nobleSha256(toBytes(data)));
}

/** RIPEMD-160 (isomorphic via @noble/hashes, immune to OpenSSL 3 legacy provider issues) */
export function ripemd160(data) {
  return nobleRipemd160(toBytes(data));
}

/** HASH160 = RIPEMD160(SHA256(data)) (isomorphic) */
export function hash160(data) {
  return nobleRipemd160(nobleSha256(toBytes(data)));
}

/** SHA-512 (isomorphic) */
export function sha512(data) {
  return nobleSha512(toBytes(data));
}

/** HMAC-SHA512 (used by BIP-32, BIP-85, and Electrum seed version prefix) */
export function hmacSha512(key, data) {
  return hmac(nobleSha512, toBytes(key), toBytes(data));
}

/** PBKDF2-HMAC-SHA512 (used by BIP-39 and Electrum seed stretching) */
export function pbkdf2Sha512(password, salt, iterations = 2048, keyLen = 64) {
  const pwd = typeof password === 'string' ? utf8ToBytes(password) : toBytes(password);
  const slt = typeof salt === 'string' ? utf8ToBytes(salt) : toBytes(salt);
  return pbkdf2(nobleSha512, pwd, slt, { c: iterations, dkLen: keyLen });
}

/**
 * BIP-340 Tagged Hash: SHA256(SHA256(tag) || SHA256(tag) || data).
 * Works for any arbitrary tag string (TapTweak, TapLeaf, TapBranch, BIP0340/challenge, etc.).
 * @param {string} tag
 * @param {Uint8Array} data
 * @returns {Uint8Array}
 */
export function taggedHash(tag, data) {
  const tagHash = sha256(utf8ToBytes(tag));
  return sha256(concatBytes(tagHash, tagHash, toBytes(data)));
}

/**
 * Compute Taproot (BIP-341) key-path tweak and tweaked output key Q = P + tG.
 * @param {Uint8Array} pubkeyOrXOnly 33-byte compressed pubkey or 32-byte x-only pubkey
 * @param {Uint8Array} [merkleRoot] Optional 32-byte Tapscript Merkle root (empty for BIP-86 key-path only)
 */
export function computeTaprootTweak(pubkeyOrXOnly, merkleRoot) {
  const input = toBytes(pubkeyOrXOnly);
  const internalXOnly = input.length === 33 ? input.slice(1, 33) : input;
  if (internalXOnly.length !== 32) {
    throw new Error('Expected 32-byte x-only or 33-byte compressed public key');
  }
  const payload = merkleRoot ? concatBytes(internalXOnly, toBytes(merkleRoot)) : internalXOnly;
  const tweak = taggedHash('TapTweak', payload);
  const tweaked = ecc.xOnlyPointAddTweak(internalXOnly, tweak);
  if (!tweaked) {
    throw new Error('Invalid Taproot tweak (resulting point at infinity)');
  }
  return {
    internalKeyXOnly: bytesToHex(internalXOnly),
    merkleRoot: merkleRoot ? bytesToHex(merkleRoot) : null,
    tweakHash: bytesToHex(tweak),
    outputKeyXOnly: bytesToHex(tweaked.xOnlyPubkey),
    outputKeyParity: tweaked.parity, // 0 = even y, 1 = odd y
    outputKeyCompressed: bytesToHex(concatBytes(Uint8Array.of(tweaked.parity === 0 ? 0x02 : 0x03), tweaked.xOnlyPubkey)),
  };
}

/**
 * Run a named cryptographic algorithm for inspection/learning/verification.
 * @param {string} algo
 * @param {string} input
 * @param {object} [options]
 */
export function runAlgorithm(algo, input, options = {}) {
  const name = String(algo || '').toLowerCase().trim();
  const encoding = options.encoding || 'utf8';

  switch (name) {
    case 'sha256': {
      const bytes = parseInputBytes(input, encoding);
      return { algorithm: 'SHA-256', inputHex: bytesToHex(bytes), outputHex: bytesToHex(sha256(bytes)), outputBytes: 32 };
    }
    case 'hash256':
    case 'sha256d':
    case 'double-sha256': {
      const bytes = parseInputBytes(input, encoding);
      const first = sha256(bytes);
      const second = sha256(first);
      return {
        algorithm: 'HASH256 (Double SHA-256)',
        inputHex: bytesToHex(bytes),
        steps: { sha256_round1: bytesToHex(first), sha256_round2: bytesToHex(second) },
        outputHex: bytesToHex(second),
        outputBytes: 32,
      };
    }
    case 'ripemd160': {
      const bytes = parseInputBytes(input, encoding);
      return { algorithm: 'RIPEMD-160', inputHex: bytesToHex(bytes), outputHex: bytesToHex(ripemd160(bytes)), outputBytes: 20 };
    }
    case 'hash160': {
      const bytes = parseInputBytes(input, encoding);
      const s = sha256(bytes);
      const r = ripemd160(s);
      return {
        algorithm: 'HASH160 (RIPEMD-160(SHA-256(x)))',
        inputHex: bytesToHex(bytes),
        steps: { sha256: bytesToHex(s), ripemd160: bytesToHex(r) },
        outputHex: bytesToHex(r),
        outputBytes: 20,
      };
    }
    case 'sha512': {
      const bytes = parseInputBytes(input, encoding);
      return { algorithm: 'SHA-512', inputHex: bytesToHex(bytes), outputHex: bytesToHex(sha512(bytes)), outputBytes: 64 };
    }
    case 'hmac-sha512': {
      const key = parseInputBytes(options.key ?? 'Bitcoin seed', options.keyEncoding || 'utf8');
      const data = parseInputBytes(input, encoding);
      const out = hmacSha512(key, data);
      return {
        algorithm: 'HMAC-SHA512',
        keyHex: bytesToHex(key),
        inputHex: bytesToHex(data),
        left32: bytesToHex(out.slice(0, 32)),
        right32: bytesToHex(out.slice(32, 64)),
        outputHex: bytesToHex(out),
        outputBytes: 64,
      };
    }
    case 'pbkdf2':
    case 'pbkdf2-sha512': {
      const salt = options.salt ?? 'mnemonic';
      const iterations = Number(options.iterations || 2048);
      const keyLen = Number(options.keyLen || 64);
      const out = pbkdf2Sha512(input, salt, iterations, keyLen);
      return {
        algorithm: 'PBKDF2-HMAC-SHA512',
        salt,
        iterations,
        outputHex: bytesToHex(out),
        outputBytes: keyLen,
      };
    }
    case 'tagged-hash':
    case 'taggedhash': {
      const tag = options.tag || 'TapTweak';
      const bytes = parseInputBytes(input, encoding);
      const tagHash = sha256(utf8ToBytes(tag));
      const out = taggedHash(tag, bytes);
      return {
        algorithm: 'BIP-340 Tagged Hash',
        tag,
        tagHashHex: bytesToHex(tagHash),
        inputHex: bytesToHex(bytes),
        outputHex: bytesToHex(out),
        outputBytes: 32,
      };
    }
    case 'taproot-tweak': {
      const pk = hexToBytes(input);
      const mr = options.merkleRoot ? hexToBytes(options.merkleRoot) : undefined;
      return { algorithm: 'BIP-341 Taproot Tweak', ...computeTaprootTweak(pk, mr) };
    }
    case 'base58-encode': {
      const bytes = parseInputBytes(input, encoding === 'utf8' ? 'hex' : encoding);
      return { algorithm: 'Base58 Encode', inputHex: bytesToHex(bytes), output: bs58.encode(bytes) };
    }
    case 'base58-decode': {
      const decoded = bs58.decode(input.trim());
      return { algorithm: 'Base58 Decode', input: input.trim(), outputHex: bytesToHex(decoded), outputBytes: decoded.length };
    }
    case 'base58check-encode': {
      const bytes = parseInputBytes(input, encoding === 'utf8' ? 'hex' : encoding);
      const checksum = hash256(bytes).slice(0, 4);
      return {
        algorithm: 'Base58Check Encode',
        payloadHex: bytesToHex(bytes),
        checksumHex: bytesToHex(checksum),
        output: bs58check.encode(bytes),
      };
    }
    case 'base58check-decode': {
      const payload = bs58check.decode(input.trim());
      const checksum = hash256(payload).slice(0, 4);
      return {
        algorithm: 'Base58Check Decode',
        input: input.trim(),
        versionByteHex: payload.length ? bytesToHex(payload.slice(0, 1)) : '',
        payloadHex: bytesToHex(payload),
        checksumHex: bytesToHex(checksum),
        valid: true,
      };
    }
    case 'bech32-encode':
    case 'bech32m-encode': {
      const hrp = options.hrp || 'bc';
      const witnessVersion = Number(options.witnessVersion ?? (name.startsWith('bech32m') ? 1 : 0));
      const program = hexToBytes(input);
      const words = [witnessVersion, ...bech32.toWords(program)];
      const encoded = name.startsWith('bech32m') ? bech32m.encode(hrp, words) : bech32.encode(hrp, words);
      return {
        algorithm: name.startsWith('bech32m') ? 'Bech32m Encode (BIP-350)' : 'Bech32 Encode (BIP-173)',
        hrp,
        witnessVersion,
        programHex: bytesToHex(program),
        output: encoded,
      };
    }
    case 'bech32-decode': {
      let decoded;
      let variant = 'bech32';
      try {
        decoded = bech32.decode(input.trim());
      } catch {
        decoded = bech32m.decode(input.trim());
        variant = 'bech32m';
      }
      const witnessVersion = decoded.words[0];
      const program = Uint8Array.from(bech32.fromWords(decoded.words.slice(1)));
      return {
        algorithm: variant === 'bech32m' ? 'Bech32m Decode (BIP-350)' : 'Bech32 Decode (BIP-173)',
        variant,
        hrp: decoded.prefix,
        witnessVersion,
        programHex: bytesToHex(program),
        programBytes: program.length,
      };
    }
    case 'descriptor-checksum': {
      const body = input.trim();
      const checksum = computeDescriptorChecksum(body);
      const verification = body.includes('#') ? verifyDescriptorChecksum(body) : null;
      return {
        algorithm: 'BIP-380 Descriptor Checksum',
        body: verification ? verification.body : body,
        checksum,
        withChecksum: `${verification ? verification.body : body}#${checksum}`,
        ...(verification ? { existingChecksumValid: verification.valid } : {}),
      };
    }
    case 'secp256k1-info': {
      return { algorithm: 'secp256k1 Parameters', ...SECP256K1_PARAMS };
    }
    default:
      throw new Error(
        `Unknown algorithm "${algo}". Supported: sha256, hash256, ripemd160, hash160, sha512, hmac-sha512, pbkdf2-sha512, tagged-hash, taproot-tweak, base58-encode, base58-decode, base58check-encode, base58check-decode, bech32-encode, bech32m-encode, bech32-decode, descriptor-checksum, secp256k1-info`,
      );
  }
}

/**
 * Return structured comparison of Bitcoin's signature/address algorithms and curves.
 */
export function getAlgorithmOverview() {
  return {
    curve: SECP256K1_PARAMS,
    addressStandards: [
      {
        type: 'P2PKH',
        bip: 'BIP-44',
        prefix: '1... (mainnet) / m..., n... (test)',
        encoding: 'Base58Check',
        hash: 'HASH160 (RIPEMD-160(SHA-256(pubkey)))',
        signatureScheme: 'ECDSA (DER, ~71-73 bytes)',
        typicalSpendVBytes: 148,
        relativeFeeVsLegacy: '100% (baseline)',
      },
      {
        type: 'P2SH-P2WPKH',
        bip: 'BIP-49',
        prefix: '3... (mainnet) / 2... (test)',
        encoding: 'Base58Check',
        hash: 'HASH160(OP_0 <20-byte pubkeyHash>)',
        signatureScheme: 'ECDSA (SegWit witness)',
        typicalSpendVBytes: 91,
        relativeFeeVsLegacy: '~61%',
      },
      {
        type: 'P2WPKH',
        bip: 'BIP-84',
        prefix: 'bc1q... (mainnet) / tb1q... (test)',
        encoding: 'Bech32 (BIP-173)',
        hash: 'HASH160(pubkey) (20-byte witness v0)',
        signatureScheme: 'ECDSA (SegWit witness)',
        typicalSpendVBytes: 68,
        relativeFeeVsLegacy: '~46%',
      },
      {
        type: 'P2TR (Taproot)',
        bip: 'BIP-86 / BIP-340 / BIP-341 / BIP-342',
        prefix: 'bc1p... (mainnet) / tb1p... (test)',
        encoding: 'Bech32m (BIP-350)',
        hash: 'TaggedHash("TapTweak", xOnlyPubkey) (32-byte witness v1)',
        signatureScheme: 'Schnorr BIP-340 (fixed 64 bytes)',
        typicalSpendVBytes: 57.5,
        relativeFeeVsLegacy: '~39%',
      },
    ],
    signaturesComparison: {
      ecdsa: {
        standard: 'SEC 1 / DER (strict BIP-66 + low-S BIP-62)',
        pubkeySizeBytes: 33,
        signatureSizeBytes: '70-72 (DER) / 64 (compact)',
        malleable: 'Historically yes; fixed by low-S + SegWit',
        batchVerification: false,
        nativeAggregation: false,
      },
      schnorr: {
        standard: 'BIP-340',
        pubkeySizeBytes: 32,
        signatureSizeBytes: 64,
        malleable: 'No (non-malleable by construction)',
        batchVerification: true,
        nativeAggregation: 'Linear (enables MuSig2 / Taproot key-path)',
      },
    },
    hashFunctions: [
      { name: 'SHA-256', bits: 256, usage: 'Mining, Taproot tagged hashes, checksums, Merkle trees' },
      { name: 'HASH256', bits: 256, usage: 'TXID, block headers, Base58Check checksum, BIP-38 salt' },
      { name: 'HASH160', bits: 160, usage: 'P2PKH / P2SH / P2WPKH addresses, BIP-32 key fingerprint' },
      { name: 'HMAC-SHA512', bits: 512, usage: 'BIP-32 HD key derivation & BIP-85 child entropy' },
      { name: 'PBKDF2-HMAC-SHA512', bits: 512, usage: 'BIP-39 mnemonic -> seed (2048 iterations)' },
      { name: 'scrypt', bits: 256, usage: 'BIP-38 encrypted WIF & encrypted wallet backups' },
      { name: 'AES-256-GCM', bits: 256, usage: 'Authenticated encrypted wallet vault backups' },
    ],
  };
}
