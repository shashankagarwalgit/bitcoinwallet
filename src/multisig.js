import { bitcoin, bip32, ecc, BIP341_NUMS_INTERNAL_KEY_HEX } from './ecc.js';
import { getNetwork, toBitcoinJsNetwork, getSlip0132ForScriptType } from './networks.js';
import { generateMnemonicPhrase, mnemonicToSeedData } from './mnemonic.js';
import { convertExtendedKey, normalizeExtendedKeyForBip32 } from './keys.js';
import { deriveTaprootScriptAddress, formatDescriptorOrigin } from './addresses.js';
import {
  bytesToHex,
  hexToBytes,
  compareBytes,
  addDescriptorChecksum,
} from './utils.js';

export const MULTISIG_SCRIPT_TYPES = ['p2sh', 'p2sh-p2wsh', 'p2wsh', 'p2tr-multi-a'];

/**
 * Sort public key byte arrays lexicographically per BIP-67.
 * @param {Uint8Array[]} pubkeys
 * @returns {Uint8Array[]}
 */
export function sortPubkeysBip67(pubkeys) {
  return [...pubkeys].sort(compareBytes);
}

/**
 * Build a BIP-342 Tapscript multi_a script:
 *   <xonly_1> OP_CHECKSIG <xonly_2> OP_CHECKSIGADD ... <xonly_n> OP_CHECKSIGADD <m> OP_NUMEQUAL
 * @param {number} m Threshold
 * @param {Uint8Array[]} xOnlyPubkeys 32-byte x-only pubkeys (already sorted if BIP-67 desired)
 */
export function buildMultiATapscript(m, xOnlyPubkeys) {
  const chunks = [];
  xOnlyPubkeys.forEach((pk, idx) => {
    chunks.push(pk);
    chunks.push(idx === 0 ? bitcoin.opcodes.OP_CHECKSIG : bitcoin.opcodes.OP_CHECKSIGADD);
  });
  chunks.push(m <= 16 ? bitcoin.opcodes.OP_1 + (m - 1) : bitcoin.script.number.encode(m));
  chunks.push(bitcoin.opcodes.OP_NUMEQUAL);
  return bitcoin.script.compile(chunks);
}

/**
 * Create an M-of-N multisig address and script details from explicit public keys.
 *
 * @param {object} params
 * @param {number} params.m Required signatures (threshold)
 * @param {(string | Uint8Array)[]} params.pubkeys Compressed (33B) or uncompressed (65B) public keys
 * @param {string} [params.scriptType='p2wsh'] p2sh | p2sh-p2wsh | p2wsh | p2tr-multi-a
 * @param {string} [params.network='mainnet']
 * @param {boolean} [params.sortKeys=true] Apply BIP-67 lexicographical key sorting
 * @param {string[]} [params.descriptorKeys] Optional origin-annotated key expressions matching input order
 */
export function createMultisigAddress(params) {
  const m = Number(params.m);
  const rawPubs = params.pubkeys || [];
  const n = rawPubs.length;
  const scriptType = String(params.scriptType || 'p2wsh').toLowerCase().trim();
  const networkName = params.network || 'mainnet';
  const netInfo = getNetwork(networkName);
  const net = toBitcoinJsNetwork(networkName);
  const sortKeys = params.sortKeys !== false;

  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || n < 1 || m > n) {
    throw new Error(`Invalid M-of-N threshold: m=${m}, n=${n}. Must satisfy 1 <= m <= n.`);
  }
  if (scriptType === 'p2sh' && n > 15) {
    throw new Error('Legacy P2SH multisig supports at most 15 public keys (520-byte script limit).');
  }
  if ((scriptType === 'p2wsh' || scriptType === 'p2sh-p2wsh') && n > 20) {
    throw new Error('P2WSH multisig supports at most 20 public keys per consensus rules.');
  }

  let entries = rawPubs.map((pk, idx) => {
    const bytes = typeof pk === 'string' ? hexToBytes(pk) : pk;
    if (scriptType === 'p2tr-multi-a' && bytes.length === 32 && ecc.isXOnlyPoint(bytes)) {
      return {
        bytes,
        xOnly: bytes,
        descKey: params.descriptorKeys?.[idx] || bytesToHex(bytes),
      };
    }
    if (!ecc.isPoint(bytes)) {
      throw new Error(`Invalid secp256k1 public key at index ${idx}`);
    }
    const compressed = ecc.pointCompress(bytes, true);
    return {
      bytes: compressed,
      xOnly: compressed.slice(1, 33),
      descKey: params.descriptorKeys?.[idx] || bytesToHex(scriptType === 'p2tr-multi-a' ? compressed.slice(1, 33) : compressed),
    };
  });

  // Deduplicate check
  const seen = new Set(entries.map((e) => bytesToHex(scriptType === 'p2tr-multi-a' ? e.xOnly : e.bytes)));
  if (seen.size !== entries.length) {
    throw new Error('Duplicate public keys are not allowed in multisig setup.');
  }

  if (sortKeys) {
    entries = entries.sort((a, b) =>
      compareBytes(
        scriptType === 'p2tr-multi-a' ? a.xOnly : a.bytes,
        scriptType === 'p2tr-multi-a' ? b.xOnly : b.bytes,
      ),
    );
  }

  const orderedPubkeys = entries.map((e) => e.bytes);
  const descFn = sortKeys ? 'sortedmulti' : 'multi';

  if (scriptType === 'p2tr-multi-a') {
    const xOnlyKeys = entries.map((e) => e.xOnly);
    const tapscript = buildMultiATapscript(m, xOnlyKeys);
    const tr = deriveTaprootScriptAddress(tapscript, { network: networkName });
    const descBody = `tr(${BIP341_NUMS_INTERNAL_KEY_HEX},${sortKeys ? 'sortedmulti_a' : 'multi_a'}(${m},${entries.map((e) => e.descKey).join(',')}))`;
    return {
      m,
      n,
      quorum: `${m}-of-${n}`,
      scriptType: 'p2tr-multi-a',
      bip67Sorted: sortKeys,
      network: netInfo.name,
      address: tr.address,
      scriptPubKeyHex: tr.scriptPubKeyHex,
      tapscriptHex: tr.tapscriptHex,
      tapscriptAsm: tr.tapscriptAsm,
      internalPubkeyHex: tr.internalPubkeyHex,
      controlBlockHex: tr.controlBlockHex,
      pubkeys: xOnlyKeys.map(bytesToHex),
      descriptor: addDescriptorChecksum(descBody),
      note: 'Uses BIP-342 Tapscript multi_a (OP_CHECKSIGADD) with BIP-341 unspendable NUMS internal key (non-interactive script-path multisig, distinct from interactive MuSig2).',
    };
  }

  const p2ms = bitcoin.payments.p2ms({ m, pubkeys: orderedPubkeys, network: net });
  const keyExprList = entries.map((e) => e.descKey).join(',');

  if (scriptType === 'p2sh') {
    const p2sh = bitcoin.payments.p2sh({ redeem: p2ms, network: net });
    return {
      m,
      n,
      quorum: `${m}-of-${n}`,
      scriptType: 'p2sh',
      bip67Sorted: sortKeys,
      network: netInfo.name,
      address: p2sh.address,
      scriptPubKeyHex: bytesToHex(p2sh.output),
      redeemScriptHex: bytesToHex(p2ms.output),
      redeemScriptAsm: bitcoin.script.toASM(p2ms.output),
      pubkeys: orderedPubkeys.map(bytesToHex),
      descriptor: addDescriptorChecksum(`sh(${descFn}(${m},${keyExprList}))`),
    };
  }

  if (scriptType === 'p2sh-p2wsh') {
    const p2wsh = bitcoin.payments.p2wsh({ redeem: p2ms, network: net });
    const p2sh = bitcoin.payments.p2sh({ redeem: p2wsh, network: net });
    return {
      m,
      n,
      quorum: `${m}-of-${n}`,
      scriptType: 'p2sh-p2wsh',
      bip67Sorted: sortKeys,
      network: netInfo.name,
      address: p2sh.address,
      scriptPubKeyHex: bytesToHex(p2sh.output),
      redeemScriptHex: bytesToHex(p2wsh.output),
      redeemScriptAsm: bitcoin.script.toASM(p2wsh.output),
      witnessScriptHex: bytesToHex(p2ms.output),
      witnessScriptAsm: bitcoin.script.toASM(p2ms.output),
      pubkeys: orderedPubkeys.map(bytesToHex),
      descriptor: addDescriptorChecksum(`sh(wsh(${descFn}(${m},${keyExprList})))`),
    };
  }

  if (scriptType === 'p2wsh') {
    const p2wsh = bitcoin.payments.p2wsh({ redeem: p2ms, network: net });
    return {
      m,
      n,
      quorum: `${m}-of-${n}`,
      scriptType: 'p2wsh',
      bip67Sorted: sortKeys,
      network: netInfo.name,
      address: p2wsh.address,
      scriptPubKeyHex: bytesToHex(p2wsh.output),
      witnessScriptHex: bytesToHex(p2ms.output),
      witnessScriptAsm: bitcoin.script.toASM(p2ms.output),
      pubkeys: orderedPubkeys.map(bytesToHex),
      descriptor: addDescriptorChecksum(`wsh(${descFn}(${m},${keyExprList}))`),
    };
  }

  throw new Error(`Unsupported multisig script type "${scriptType}". Supported: ${MULTISIG_SCRIPT_TYPES.join(', ')}`);
}

/**
 * Determine standard BIP-48 derivation path for multisig.
 * scriptTypeCode: 1' = P2SH-P2WSH, 2' = P2WSH; legacy BIP-45 = m/45'
 */
export function getMultisigDerivationPath(scriptType, networkName = 'mainnet', account = 0) {
  const net = getNetwork(networkName);
  const st = String(scriptType || 'p2wsh').toLowerCase();
  if (st === 'p2sh') return `m/45'`;
  if (st === 'p2sh-p2wsh') return `m/48'/${net.coinType}'/${account}'/1'`;
  if (st === 'p2wsh') return `m/48'/${net.coinType}'/${account}'/2'`;
  // Custom purpose for Tapscript multi_a (BIP-48 script type 3' placeholder)
  return `m/48'/${net.coinType}'/${account}'/3'`;
}

/**
 * Build BSMS (BIP-129 Bitcoin Secure Multisig Setup) configuration record.
 */
function buildBsmsRecord({ descriptorTemplate, pathRestrictions = '/0/*,/1/*', firstAddress }) {
  return [
    'BSMS 1.0',
    descriptorTemplate,
    pathRestrictions,
    firstAddress,
  ].join('\n');
}

/**
 * Derive multisig addresses from an array of cosigner extended public keys (xpub/Ypub/Zpub/tpub/Upub/Vpub).
 *
 * @param {object} params
 * @param {number} params.m
 * @param {Array<{ xpub: string, fingerprint?: string, derivationPath?: string, label?: string } | string>} params.cosigners
 * @param {string} [params.scriptType='p2wsh']
 * @param {string} [params.network='mainnet']
 * @param {number} [params.change=0]
 * @param {number} [params.startIndex=0]
 * @param {number} [params.count=5]
 * @param {boolean} [params.sortKeys=true]
 */
export function deriveMultisigFromXpubs(params) {
  const m = Number(params.m);
  const networkName = params.network || 'mainnet';
  const net = toBitcoinJsNetwork(networkName);
  const scriptType = String(params.scriptType || 'p2wsh').toLowerCase();
  const sortKeys = params.sortKeys !== false;
  const change = Number(params.change ?? 0);
  const startIndex = Number(params.startIndex ?? 0);
  const count = Number(params.count ?? 5);

  const normalizedCosigners = (params.cosigners || []).map((c, idx) => {
    const obj = typeof c === 'string' ? { xpub: c } : c;
    const { normalized, info } = normalizeExtendedKeyForBip32(obj.xpub);
    if (info.isPrivate) {
      throw new Error(`Cosigner #${idx + 1} provided a private extended key; use public extended keys (xpub/Zpub/Vpub).`);
    }
    const node = bip32.fromBase58(normalized, net);
    const fp = (obj.fingerprint || info.fingerprint).toLowerCase();
    const path = obj.derivationPath || getMultisigDerivationPath(scriptType, networkName, 0);
    return {
      label: obj.label || `Cosigner ${idx + 1}`,
      fingerprint: fp,
      derivationPath: path,
      xpub: normalized,
      originalXpub: obj.xpub.trim(),
      node,
      descriptorKey: (branch) => `${formatDescriptorOrigin(fp, path, normalized)}/${branch}`,
    };
  });

  const n = normalizedCosigners.length;
  if (m < 1 || m > n) throw new Error(`Invalid quorum ${m}-of-${n}`);

  const descFn = scriptType === 'p2tr-multi-a'
    ? (sortKeys ? 'sortedmulti_a' : 'multi_a')
    : (sortKeys ? 'sortedmulti' : 'multi');

  const wrapDescriptor = (expr) => {
    if (scriptType === 'p2sh') return `sh(${expr})`;
    if (scriptType === 'p2sh-p2wsh') return `sh(wsh(${expr}))`;
    if (scriptType === 'p2wsh') return `wsh(${expr})`;
    return `tr(${BIP341_NUMS_INTERNAL_KEY_HEX},${expr})`;
  };

  const receiveDescriptor = addDescriptorChecksum(
    wrapDescriptor(`${descFn}(${m},${normalizedCosigners.map((c) => c.descriptorKey('0/*')).join(',')})`),
  );
  const changeDescriptor = addDescriptorChecksum(
    wrapDescriptor(`${descFn}(${m},${normalizedCosigners.map((c) => c.descriptorKey('1/*')).join(',')})`),
  );
  const bsmsTemplate = addDescriptorChecksum(
    wrapDescriptor(`${descFn}(${m},${normalizedCosigners.map((c) => c.descriptorKey('/**')).join(',')})`),
  );

  const addresses = [];
  for (let i = startIndex; i < startIndex + count; i++) {
    const pubkeys = normalizedCosigners.map((c) => c.node.derive(change).derive(i).publicKey);
    const ms = createMultisigAddress({
      m,
      pubkeys,
      scriptType,
      network: networkName,
      sortKeys,
    });
    addresses.push({
      index: i,
      change,
      relativePath: `${change}/${i}`,
      address: ms.address,
      scriptPubKeyHex: ms.scriptPubKeyHex,
      ...(ms.redeemScriptHex ? { redeemScriptHex: ms.redeemScriptHex } : {}),
      ...(ms.witnessScriptHex ? { witnessScriptHex: ms.witnessScriptHex } : {}),
      ...(ms.tapscriptHex ? { tapscriptHex: ms.tapscriptHex } : {}),
      pubkeys: ms.pubkeys,
    });
  }

  return {
    quorum: `${m}-of-${n}`,
    m,
    n,
    scriptType,
    network: getNetwork(networkName).name,
    bip67Sorted: sortKeys,
    receiveDescriptor,
    changeDescriptor,
    bsms: buildBsmsRecord({
      descriptorTemplate: bsmsTemplate.replace(/#.*$/, ''),
      firstAddress: addresses[0]?.address || '',
    }),
    cosigners: normalizedCosigners.map((c) => ({
      label: c.label,
      fingerprint: c.fingerprint,
      derivationPath: c.derivationPath,
      xpub: c.xpub,
      originalXpub: c.originalXpub,
    })),
    addresses,
  };
}

/**
 * Generate a complete brand-new M-of-N HD multisig vault with N independent BIP-39 cosigner wallets!
 * Each cosigner has its own mnemonic, master fingerprint, BIP-48 derivation path, and xprv/xpub/Zpub.
 *
 * @param {object} [options]
 * @param {number} [options.m=2]
 * @param {number} [options.n=3]
 * @param {string} [options.scriptType='p2wsh'] p2sh | p2sh-p2wsh | p2wsh | p2tr-multi-a
 * @param {string} [options.network='mainnet']
 * @param {number} [options.words=24]
 * @param {string} [options.language='english']
 * @param {number} [options.account=0]
 * @param {number} [options.addressCount=5]
 * @param {boolean} [options.sortKeys=true]
 */
export function generateMultisigVault(options = {}) {
  const m = Number(options.m ?? 2);
  const n = Number(options.n ?? 3);
  const scriptType = String(options.scriptType || 'p2wsh').toLowerCase();
  const networkName = options.network || 'mainnet';
  const net = toBitcoinJsNetwork(networkName);
  const words = Number(options.words ?? 24);
  const language = options.language || 'english';
  const account = Number(options.account ?? 0);
  const addressCount = Number(options.addressCount ?? 5);
  const sortKeys = options.sortKeys !== false;

  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || n < 2 || m > n) {
    throw new Error(`Invalid multisig quorum ${m}-of-${n}. Require 1 <= m <= n and n >= 2.`);
  }

  const derivationPath = getMultisigDerivationPath(scriptType, networkName, account);
  const slip = scriptType === 'p2wsh' || scriptType === 'p2sh-p2wsh'
    ? getSlip0132ForScriptType(networkName, scriptType)
    : null;

  const cosigners = [];
  for (let i = 0; i < n; i++) {
    const mnemonicObj = generateMnemonicPhrase({ words, language });
    const seedData = mnemonicToSeedData(mnemonicObj.mnemonic, '', mnemonicObj.language);
    const root = bip32.fromSeed(seedData.seed, net);
    const accountNode = root.derivePath(derivationPath);
    const rawXpub = accountNode.neutered().toBase58();
    const rawXprv = accountNode.toBase58();
    const slipXpub = slip ? convertExtendedKey(rawXpub, slip.pubPrefix).converted : rawXpub;
    const slipXprv = slip ? convertExtendedKey(rawXprv, slip.prvPrefix).converted : rawXprv;

    cosigners.push({
      id: i + 1,
      label: `Cosigner ${i + 1}`,
      mnemonic: mnemonicObj.mnemonic,
      language: mnemonicObj.language,
      masterFingerprint: bytesToHex(root.fingerprint),
      derivationPath,
      rootXprv: root.toBase58(),
      xprv: rawXprv,
      xpub: rawXpub,
      slip0132Prefix: slip ? slip.pubPrefix : (networkName === 'mainnet' ? 'xpub' : 'tpub'),
      slip0132Xpub: slipXpub,
      slip0132Xprv: slipXprv,
    });
  }

  const derived = deriveMultisigFromXpubs({
    m,
    scriptType,
    network: networkName,
    sortKeys,
    count: addressCount,
    cosigners: cosigners.map((c) => ({
      label: c.label,
      xpub: c.xpub,
      fingerprint: c.masterFingerprint,
      derivationPath: c.derivationPath,
    })),
  });

  // Coldcard/Sparrow-compatible public wallet configuration export (no private material)
  const coldcardConfigLines = [
    `Name: ${m}-of-${n} ${scriptType.toUpperCase()} Vault`,
    `Policy: ${m} of ${n}`,
    `Derivation: ${derivationPath}`,
    `Format: ${scriptType.toUpperCase()}`,
    '',
    ...cosigners.map((c) => `${c.masterFingerprint.toUpperCase()}: ${c.slip0132Xpub}`),
  ];

  return {
    walletType: 'multisig-vault',
    createdAt: new Date().toISOString(),
    quorum: `${m}-of-${n}`,
    m,
    n,
    scriptType,
    network: getNetwork(networkName).name,
    bip67Sorted: sortKeys,
    derivationPath,
    receiveDescriptor: derived.receiveDescriptor,
    changeDescriptor: derived.changeDescriptor,
    bsms: derived.bsms,
    coldcardTextConfig: coldcardConfigLines.join('\n'),
    cosigners,
    addresses: derived.addresses,
  };
}
