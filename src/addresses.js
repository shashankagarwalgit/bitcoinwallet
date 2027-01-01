import bs58check from 'bs58check';
import { bech32, bech32m } from 'bech32';
import { bitcoin, ecc, BIP341_NUMS_INTERNAL_KEY_HEX } from './ecc.js';
import { getNetwork, toBitcoinJsNetwork } from './networks.js';
import { hash160, hash256, computeTaprootTweak } from './algorithms.js';
import { formatPrivateKeyDetails, parsePrivateKeyAnyFormat } from './keys.js';
import {
  bytesToHex,
  hexToBytes,
  concatBytes,
  addDescriptorChecksum,
} from './utils.js';

export const ADDRESS_TYPES = [
  'p2pkh',
  'p2pkh-uncompressed',
  'p2sh-p2wpkh',
  'p2wpkh',
  'p2tr',
];

/**
 * Derive a specific Bitcoin address from a 33-byte compressed (or 65-byte uncompressed) public key.
 * @param {Uint8Array | string} pubkeyInput
 * @param {string} [type='p2wpkh'] p2pkh | p2pkh-uncompressed | p2sh-p2wpkh | p2wpkh | p2tr | p2pk
 * @param {string} [networkName='mainnet']
 * @param {object} [options]
 * @param {string} [options.descriptorKeyExpr] Optional key expression for descriptor (e.g. "[fp/84'/0'/0']xpub.../0/0")
 */
export function deriveAddressFromPubkey(pubkeyInput, type = 'p2wpkh', networkName = 'mainnet', options = {}) {
  const rawPub = typeof pubkeyInput === 'string' ? hexToBytes(pubkeyInput) : pubkeyInput;
  const net = toBitcoinJsNetwork(networkName);
  const netInfo = getNetwork(networkName);
  const t = String(type || 'p2wpkh').toLowerCase().trim();

  if (rawPub.length === 32 && t === 'p2tr') {
    const payment = bitcoin.payments.p2tr({ internalPubkey: rawPub, network: net });
    const descBase = `tr(${options.descriptorKeyExpr || bytesToHex(rawPub)})`;
    return {
      type: 'p2tr',
      label: 'Taproot (P2TR, BIP-86)',
      encoding: 'bech32m',
      network: netInfo.name,
      address: payment.address,
      scriptPubKeyHex: bytesToHex(payment.output),
      scriptPubKeyAsm: bitcoin.script.toASM(payment.output),
      internalPubkeyHex: bytesToHex(rawPub),
      outputPubkeyHex: bytesToHex(payment.pubkey),
      witnessVersion: 1,
      witnessProgramHex: bytesToHex(payment.pubkey),
      descriptor: addDescriptorChecksum(descBase),
    };
  }

  if (!ecc.isPoint(rawPub)) {
    throw new Error('Invalid secp256k1 public key');
  }
  const compressed = ecc.pointCompress(rawPub, true);
  const uncompressed = ecc.pointCompress(rawPub, false);

  switch (t) {
    case 'p2pkh':
    case 'legacy': {
      const payment = bitcoin.payments.p2pkh({ pubkey: compressed, network: net });
      const descBase = `pkh(${options.descriptorKeyExpr || bytesToHex(compressed)})`;
      return {
        type: 'p2pkh',
        label: 'Legacy (P2PKH, BIP-44)',
        encoding: 'base58check',
        network: netInfo.name,
        address: payment.address,
        scriptPubKeyHex: bytesToHex(payment.output),
        scriptPubKeyAsm: bitcoin.script.toASM(payment.output),
        pubkeyHex: bytesToHex(compressed),
        hash160Hex: bytesToHex(payment.hash),
        descriptor: addDescriptorChecksum(descBase),
      };
    }

    case 'p2pkh-uncompressed':
    case 'legacy-uncompressed': {
      const payment = bitcoin.payments.p2pkh({ pubkey: uncompressed, network: net });
      const descBase = `pkh(${bytesToHex(uncompressed)})`;
      return {
        type: 'p2pkh-uncompressed',
        label: 'Legacy Uncompressed (P2PKH, pre-BIP-44)',
        encoding: 'base58check',
        network: netInfo.name,
        address: payment.address,
        scriptPubKeyHex: bytesToHex(payment.output),
        scriptPubKeyAsm: bitcoin.script.toASM(payment.output),
        pubkeyHex: bytesToHex(uncompressed),
        hash160Hex: bytesToHex(payment.hash),
        descriptor: addDescriptorChecksum(descBase),
        warning: 'Uncompressed keys produce larger, more expensive transactions and are deprecated for modern wallets.',
      };
    }

    case 'p2sh-p2wpkh':
    case 'nested-segwit':
    case 'wrapped-segwit': {
      const p2wpkh = bitcoin.payments.p2wpkh({ pubkey: compressed, network: net });
      const payment = bitcoin.payments.p2sh({ redeem: p2wpkh, network: net });
      const descBase = `sh(wpkh(${options.descriptorKeyExpr || bytesToHex(compressed)}))`;
      return {
        type: 'p2sh-p2wpkh',
        label: 'Nested SegWit (P2SH-P2WPKH, BIP-49)',
        encoding: 'base58check',
        network: netInfo.name,
        address: payment.address,
        scriptPubKeyHex: bytesToHex(payment.output),
        scriptPubKeyAsm: bitcoin.script.toASM(payment.output),
        redeemScriptHex: bytesToHex(p2wpkh.output),
        redeemScriptAsm: bitcoin.script.toASM(p2wpkh.output),
        pubkeyHex: bytesToHex(compressed),
        hash160Hex: bytesToHex(payment.hash),
        descriptor: addDescriptorChecksum(descBase),
      };
    }

    case 'p2wpkh':
    case 'segwit':
    case 'native-segwit':
    case 'bech32': {
      const payment = bitcoin.payments.p2wpkh({ pubkey: compressed, network: net });
      const descBase = `wpkh(${options.descriptorKeyExpr || bytesToHex(compressed)})`;
      return {
        type: 'p2wpkh',
        label: 'Native SegWit (P2WPKH, BIP-84)',
        encoding: 'bech32',
        network: netInfo.name,
        address: payment.address,
        scriptPubKeyHex: bytesToHex(payment.output),
        scriptPubKeyAsm: bitcoin.script.toASM(payment.output),
        pubkeyHex: bytesToHex(compressed),
        hash160Hex: bytesToHex(payment.hash),
        witnessVersion: 0,
        witnessProgramHex: bytesToHex(payment.hash),
        descriptor: addDescriptorChecksum(descBase),
      };
    }

    case 'p2tr':
    case 'taproot':
    case 'bech32m': {
      const xOnly = compressed.slice(1, 33);
      const tweak = computeTaprootTweak(xOnly);
      const payment = bitcoin.payments.p2tr({ internalPubkey: xOnly, network: net });
      const descBase = `tr(${options.descriptorKeyExpr || bytesToHex(xOnly)})`;
      return {
        type: 'p2tr',
        label: 'Taproot (P2TR, BIP-86)',
        encoding: 'bech32m',
        network: netInfo.name,
        address: payment.address,
        scriptPubKeyHex: bytesToHex(payment.output),
        scriptPubKeyAsm: bitcoin.script.toASM(payment.output),
        internalPubkeyHex: bytesToHex(xOnly),
        outputPubkeyHex: bytesToHex(payment.pubkey),
        tweakHashHex: tweak.tweakHash,
        outputParity: tweak.outputKeyParity,
        witnessVersion: 1,
        witnessProgramHex: bytesToHex(payment.pubkey),
        descriptor: addDescriptorChecksum(descBase),
      };
    }

    case 'p2pk': {
      const payment = bitcoin.payments.p2pk({ pubkey: compressed, network: net });
      const descBase = `pk(${options.descriptorKeyExpr || bytesToHex(compressed)})`;
      return {
        type: 'p2pk',
        label: 'Pay-to-Public-Key (P2PK, Satoshi-era)',
        encoding: 'raw-script',
        network: netInfo.name,
        address: null,
        note: 'P2PK has no standard Base58/Bech32 address format; it locks funds directly to the raw scriptPubKey.',
        scriptPubKeyHex: bytesToHex(payment.output),
        scriptPubKeyAsm: bitcoin.script.toASM(payment.output),
        pubkeyHex: bytesToHex(compressed),
        descriptor: addDescriptorChecksum(descBase),
      };
    }

    default:
      throw new Error(`Unsupported address type "${type}". Supported: p2pkh, p2pkh-uncompressed, p2sh-p2wpkh, p2wpkh, p2tr, p2pk`);
  }
}

/**
 * Derive ALL supported address formats for a single public key simultaneously.
 * @param {Uint8Array | string} pubkeyInput
 * @param {string} [networkName='mainnet']
 */
export function deriveAllAddressesFromPubkey(pubkeyInput, networkName = 'mainnet') {
  return {
    p2pkh: deriveAddressFromPubkey(pubkeyInput, 'p2pkh', networkName),
    p2pkhUncompressed: deriveAddressFromPubkey(pubkeyInput, 'p2pkh-uncompressed', networkName),
    p2shP2wpkh: deriveAddressFromPubkey(pubkeyInput, 'p2sh-p2wpkh', networkName),
    p2wpkh: deriveAddressFromPubkey(pubkeyInput, 'p2wpkh', networkName),
    p2tr: deriveAddressFromPubkey(pubkeyInput, 'p2tr', networkName),
    p2pk: deriveAddressFromPubkey(pubkeyInput, 'p2pk', networkName),
  };
}

/**
 * Derive a complete single-key wallet object (all private/public key formats + all addresses).
 * @param {Uint8Array | string} [privateKeyInput] If omitted, generates a fresh CSPRNG key
 * @param {string} [networkName='mainnet']
 */
export function generateSingleKeyWallet(privateKeyInput, networkName = 'mainnet', options = {}) {
  let privBytes;
  let detectedFormat = 'csprng';
  if (privateKeyInput !== undefined && privateKeyInput !== null && privateKeyInput !== '') {
    const parsed = typeof privateKeyInput === 'string'
      ? parsePrivateKeyAnyFormat(privateKeyInput, options.format || 'auto')
      : { privateKey: new Uint8Array(privateKeyInput), detectedFormat: 'raw-bytes' };
    privBytes = parsed.privateKey;
    detectedFormat = parsed.detectedFormat;
  } else {
    throw new Error('Use generateRandomSingleKeyWallet or pass private key bytes');
  }
  const keyDetails = formatPrivateKeyDetails(privBytes, networkName);
  const addresses = deriveAllAddressesFromPubkey(keyDetails.publicKey.compressed, networkName);
  return {
    network: keyDetails.network,
    sourceFormat: detectedFormat,
    ...keyDetails,
    addresses,
  };
}

/**
 * Derive a Taproot P2TR script-path address using a single custom Tapscript leaf.
 * Uses BIP-341 unspendable NUMS internal key by default so spending requires the script path.
 * @param {Uint8Array | string} tapscriptBytes Compiled Tapscript bytes/hex
 * @param {object} [options]
 * @param {string} [options.network='mainnet']
 * @param {string | Uint8Array} [options.internalPubkey] Optional 32-byte x-only internal key (defaults to BIP-341 NUMS)
 */
export function deriveTaprootScriptAddress(tapscriptBytes, options = {}) {
  const networkName = options.network || 'mainnet';
  const net = toBitcoinJsNetwork(networkName);
  const scriptBuf = typeof tapscriptBytes === 'string' ? hexToBytes(tapscriptBytes) : tapscriptBytes;
  const internalPubkey = options.internalPubkey
    ? (typeof options.internalPubkey === 'string' ? hexToBytes(options.internalPubkey) : options.internalPubkey)
    : hexToBytes(BIP341_NUMS_INTERNAL_KEY_HEX);

  const scriptTree = { output: scriptBuf };
  const payment = bitcoin.payments.p2tr({
    internalPubkey,
    scriptTree,
    redeem: { output: scriptBuf, redeemVersion: 0xc0 },
    network: net,
  });

  return {
    type: 'p2tr-script-path',
    network: getNetwork(networkName).name,
    address: payment.address,
    internalPubkeyHex: bytesToHex(internalPubkey),
    outputPubkeyHex: bytesToHex(payment.pubkey),
    scriptPubKeyHex: bytesToHex(payment.output),
    merkleRootHex: payment.hash ? bytesToHex(payment.hash) : null,
    controlBlockHex: payment.witness?.[payment.witness.length - 1]
      ? bytesToHex(payment.witness[payment.witness.length - 1])
      : null,
    tapscriptHex: bytesToHex(scriptBuf),
    tapscriptAsm: bitcoin.script.toASM(scriptBuf),
  };
}

/**
 * Validate and inspect any Bitcoin address (mainnet, testnet, signet, regtest).
 * Reports network, type, encoding (Base58Check/Bech32/Bech32m), hash/witness program, and scriptPubKey.
 * @param {string} addr
 */
export function inspectAddress(addr) {
  const clean = String(addr || '').trim();
  if (!clean) {
    return { valid: false, address: clean, error: 'Empty address' };
  }

  // Attempt Bech32 / Bech32m first
  const lower = clean.toLowerCase();
  if (lower.startsWith('bc1') || lower.startsWith('tb1') || lower.startsWith('bcrt1')) {
    if (clean !== clean.toLowerCase() && clean !== clean.toUpperCase()) {
      return { valid: false, address: clean, error: 'Mixed-case Bech32/Bech32m address is invalid' };
    }
    let decoded;
    let encoding = 'bech32';
    try {
      decoded = bech32.decode(lower);
    } catch {
      try {
        decoded = bech32m.decode(lower);
        encoding = 'bech32m';
      } catch (err) {
        return { valid: false, address: clean, error: `Invalid Bech32/Bech32m checksum or format: ${err.message}` };
      }
    }

    const hrp = decoded.prefix;
    const witnessVersion = decoded.words[0];
    const program = Uint8Array.from(bech32.fromWords(decoded.words.slice(1)));

    // BIP-350 strictly mandates Bech32 for witness v0 and Bech32m for witness v1-v16
    if (witnessVersion === 0 && encoding !== 'bech32') {
      return { valid: false, address: clean, error: 'Witness v0 addresses MUST use Bech32 (not Bech32m) per BIP-350' };
    }
    if (witnessVersion > 0 && encoding !== 'bech32m') {
      return { valid: false, address: clean, error: `Witness v${witnessVersion} addresses MUST use Bech32m (not Bech32) per BIP-350` };
    }
    if (witnessVersion > 16 || program.length < 2 || program.length > 40) {
      return { valid: false, address: clean, error: 'Invalid witness version or program length' };
    }

    const network = hrp === 'bc' ? 'mainnet' : hrp === 'tb' ? 'testnet/signet' : 'regtest';
    let type = `unknown-witness-v${witnessVersion}`;
    if (witnessVersion === 0 && program.length === 20) type = 'p2wpkh';
    else if (witnessVersion === 0 && program.length === 32) type = 'p2wsh';
    else if (witnessVersion === 1 && program.length === 32) type = 'p2tr';
    else if (witnessVersion === 0) {
      return { valid: false, address: clean, error: `Invalid witness v0 program length (${program.length}, expected 20 or 32)` };
    }

    const opVersion = witnessVersion === 0 ? bitcoin.opcodes.OP_0 : bitcoin.opcodes.OP_1 + (witnessVersion - 1);
    const scriptPubKey = bitcoin.script.compile([opVersion, program]);

    return {
      valid: true,
      address: clean,
      network,
      hrp,
      type,
      encoding,
      witnessVersion,
      witnessProgramHex: bytesToHex(program),
      witnessProgramLength: program.length,
      scriptPubKeyHex: bytesToHex(scriptPubKey),
      scriptPubKeyAsm: bitcoin.script.toASM(scriptPubKey),
      bip: type === 'p2wpkh' ? 'BIP-84 / BIP-173' : type === 'p2wsh' ? 'BIP-141 / BIP-173' : type === 'p2tr' ? 'BIP-86 / BIP-341 / BIP-350' : 'BIP-350',
    };
  }

  // Attempt Base58Check (P2PKH / P2SH)
  try {
    const payload = bs58check.decode(clean);
    if (payload.length !== 21) {
      return { valid: false, address: clean, error: `Invalid Base58Check address payload length (${payload.length}, expected 21)` };
    }
    const versionByte = payload[0];
    const hash = payload.slice(1, 21);
    const checksum = hash256(payload).slice(0, 4);

    let network = null;
    let type = null;
    let scriptPubKey = null;

    if (versionByte === 0x00) {
      network = 'mainnet';
      type = 'p2pkh';
      scriptPubKey = bitcoin.payments.p2pkh({ hash, network: toBitcoinJsNetwork('mainnet') }).output;
    } else if (versionByte === 0x05) {
      network = 'mainnet';
      type = 'p2sh (p2sh-p2wpkh or p2sh-multisig)';
      scriptPubKey = bitcoin.payments.p2sh({ hash, network: toBitcoinJsNetwork('mainnet') }).output;
    } else if (versionByte === 0x6f) {
      network = 'testnet/signet/regtest';
      type = 'p2pkh';
      scriptPubKey = bitcoin.payments.p2pkh({ hash, network: toBitcoinJsNetwork('testnet') }).output;
    } else if (versionByte === 0xc4) {
      network = 'testnet/signet/regtest';
      type = 'p2sh (p2sh-p2wpkh or p2sh-multisig)';
      scriptPubKey = bitcoin.payments.p2sh({ hash, network: toBitcoinJsNetwork('testnet') }).output;
    } else {
      return { valid: false, address: clean, error: `Unknown Base58Check address version byte: 0x${versionByte.toString(16)}` };
    }

    return {
      valid: true,
      address: clean,
      network,
      type,
      encoding: 'base58check',
      versionByteHex: '0x' + versionByte.toString(16).padStart(2, '0'),
      hash160Hex: bytesToHex(hash),
      checksumHex: bytesToHex(checksum),
      scriptPubKeyHex: bytesToHex(scriptPubKey),
      scriptPubKeyAsm: bitcoin.script.toASM(scriptPubKey),
      bip: versionByte === 0x00 || versionByte === 0x6f ? 'BIP-44 (Legacy)' : 'BIP-16 / BIP-49',
    };
  } catch (err) {
    return { valid: false, address: clean, error: `Invalid Bitcoin address: ${err.message}` };
  }
}

/**
 * Compute P2WSH output directly from a witnessScript.
 * @param {Uint8Array} witnessScript
 * @param {string} [networkName='mainnet']
 */
export function buildP2wsh(witnessScript, networkName = 'mainnet') {
  const net = toBitcoinJsNetwork(networkName);
  const payment = bitcoin.payments.p2wsh({ redeem: { output: witnessScript, network: net }, network: net });
  return {
    address: payment.address,
    scriptPubKey: payment.output,
    witnessScript,
    hashHex: bytesToHex(payment.hash),
  };
}

/**
 * Compute P2SH-P2WSH output directly from a witnessScript.
 * @param {Uint8Array} witnessScript
 * @param {string} [networkName='mainnet']
 */
export function buildP2shP2wsh(witnessScript, networkName = 'mainnet') {
  const net = toBitcoinJsNetwork(networkName);
  const p2wsh = bitcoin.payments.p2wsh({ redeem: { output: witnessScript, network: net }, network: net });
  const payment = bitcoin.payments.p2sh({ redeem: p2wsh, network: net });
  return {
    address: payment.address,
    scriptPubKey: payment.output,
    redeemScript: p2wsh.output,
    witnessScript,
    hashHex: bytesToHex(payment.hash),
  };
}

/**
 * Compute P2SH output directly from a redeemScript.
 * @param {Uint8Array} redeemScript
 * @param {string} [networkName='mainnet']
 */
export function buildP2sh(redeemScript, networkName = 'mainnet') {
  const net = toBitcoinJsNetwork(networkName);
  const payment = bitcoin.payments.p2sh({ redeem: { output: redeemScript, network: net }, network: net });
  return {
    address: payment.address,
    scriptPubKey: payment.output,
    redeemScript,
    hashHex: bytesToHex(payment.hash),
  };
}

/**
 * Compute BIP-32/Bitcoin output descriptor key expression with origin fingerprint.
 */
export function formatDescriptorOrigin(masterFingerprintHex, derivationPath, keyStr) {
  const cleanPath = String(derivationPath || '').replace(/^m\/?/i, '');
  if (masterFingerprintHex && cleanPath) {
    return `[${masterFingerprintHex.toLowerCase()}/${cleanPath}]${keyStr}`;
  }
  return keyStr;
}

/**
 * Utility exported for convenience when verifying Taproot raw outputs.
 */
export function isValidBitcoinAddress(addr, expectedNetwork) {
  const info = inspectAddress(addr);
  if (!info.valid) return false;
  if (!expectedNetwork) return true;
  const target = getNetwork(expectedNetwork);
  if (target.name === 'mainnet') return info.network === 'mainnet';
  if (target.name === 'regtest') return info.network === 'regtest' || info.network.includes('regtest');
  return info.network.includes('testnet');
}

export { concatBytes, hash160 };
