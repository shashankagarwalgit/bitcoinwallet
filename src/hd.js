import { bip32 } from './ecc.js';
import { getNetwork, toBitcoinJsNetwork, getSlip0132ForScriptType } from './networks.js';
import { mnemonicToSeedData, generateMnemonicPhrase } from './mnemonic.js';
import {
  privateKeyToWif,
  convertExtendedKey,
  normalizeExtendedKeyForBip32,
  formatPrivateKeyDetails,
} from './keys.js';
import { deriveAddressFromPubkey, formatDescriptorOrigin } from './addresses.js';
import { bytesToHex, hexToBytes, addDescriptorChecksum, uint32BE } from './utils.js';

export const BIP_STANDARDS = {
  bip44: { purpose: 44, type: 'p2pkh', label: 'Legacy (P2PKH)', pathPrefix: '44' },
  bip49: { purpose: 49, type: 'p2sh-p2wpkh', label: 'Nested SegWit (P2SH-P2WPKH)', pathPrefix: '49' },
  bip84: { purpose: 84, type: 'p2wpkh', label: 'Native SegWit (P2WPKH)', pathPrefix: '84' },
  bip86: { purpose: 86, type: 'p2tr', label: 'Taproot (P2TR)', pathPrefix: '86' },
};

/**
 * Resolve standard account derivation path for a given BIP standard and network.
 * @param {string} standard bip44 | bip49 | bip84 | bip86 | p2pkh | p2sh-p2wpkh | p2wpkh | p2tr
 * @param {string} [networkName='mainnet']
 * @param {number} [account=0]
 */
export function getStandardAccountPath(standard, networkName = 'mainnet', account = 0) {
  const net = getNetwork(networkName);
  const key = String(standard || 'bip84').toLowerCase().trim();
  const map = {
    bip44: 44, p2pkh: 44, legacy: 44,
    bip49: 49, 'p2sh-p2wpkh': 49, 'nested-segwit': 49, 'wrapped-segwit': 49,
    bip84: 84, p2wpkh: 84, segwit: 84, 'native-segwit': 84, bech32: 84,
    bip86: 86, p2tr: 86, taproot: 86, bech32m: 86,
  };
  const purpose = map[key];
  if (!purpose) {
    throw new Error(`Unknown BIP standard "${standard}". Supported: bip44, bip49, bip84, bip86`);
  }
  return `m/${purpose}'/${net.coinType}'/${account}'`;
}

/**
 * Resolve address type from standard alias.
 */
export function resolveAddressType(standard) {
  const key = String(standard || 'p2wpkh').toLowerCase().trim();
  if (key === 'bip44' || key === 'p2pkh' || key === 'legacy') return 'p2pkh';
  if (key === 'bip49' || key === 'p2sh-p2wpkh' || key === 'nested-segwit' || key === 'wrapped-segwit') return 'p2sh-p2wpkh';
  if (key === 'bip84' || key === 'p2wpkh' || key === 'segwit' || key === 'native-segwit' || key === 'bech32') return 'p2wpkh';
  if (key === 'bip86' || key === 'p2tr' || key === 'taproot' || key === 'bech32m') return 'p2tr';
  throw new Error(`Unknown address type/standard "${standard}"`);
}

/**
 * Create a BIP-32 root node from seed bytes/hex or BIP-39 mnemonic.
 * @param {object} input
 * @param {string} [input.mnemonic]
 * @param {string} [input.passphrase='']
 * @param {string} [input.language='auto']
 * @param {string | Uint8Array} [input.seed]
 * @param {string} [input.network='mainnet']
 */
export function createRootNode(input = {}) {
  const networkName = input.network || 'mainnet';
  const net = toBitcoinJsNetwork(networkName);
  let seedBytes;
  let mnemonicMeta = null;

  if (input.seed) {
    seedBytes = typeof input.seed === 'string' ? hexToBytes(input.seed) : input.seed;
    if (seedBytes.length < 16 || seedBytes.length > 64) {
      throw new Error('BIP-32 seed must be between 16 and 64 bytes (typically 64 bytes)');
    }
  } else if (input.mnemonic) {
    const data = mnemonicToSeedData(input.mnemonic, input.passphrase || '', input.language || 'auto');
    seedBytes = data.seed;
    mnemonicMeta = {
      mnemonic: input.mnemonic.trim().replace(/\s+/g, ' '),
      language: data.language,
      wordCount: data.wordCount,
      entropyHex: data.entropyHex,
      hasPassphrase: data.hasPassphrase,
    };
  } else {
    throw new Error('Provide either mnemonic or seed');
  }

  const root = bip32.fromSeed(seedBytes, net);
  return {
    root,
    seedBytes,
    seedHex: bytesToHex(seedBytes),
    masterFingerprint: bytesToHex(root.fingerprint),
    xprv: root.toBase58(),
    xpub: root.neutered().toBase58(),
    network: getNetwork(networkName).name,
    mnemonicMeta,
  };
}

/**
 * Derive an account summary with SLIP-0132 extended keys and receiving/change addresses.
 * @param {object} rootInfo Result of createRootNode()
 * @param {object} [options]
 * @param {string} [options.standard='bip84'] bip44 | bip49 | bip84 | bip86
 * @param {number} [options.account=0]
 * @param {number} [options.change=0] 0 = external/receive, 1 = internal/change
 * @param {number} [options.startIndex=0]
 * @param {number} [options.count=5]
 */
export function deriveAccount(rootInfo, options = {}) {
  const networkName = rootInfo.network || 'mainnet';
  const addressType = resolveAddressType(options.standard || 'bip84');
  const account = Number(options.account ?? 0);
  const change = Number(options.change ?? 0);
  const startIndex = Number(options.startIndex ?? 0);
  const count = Number(options.count ?? 5);

  const accountPath = options.customPath
    ? String(options.customPath).trim()
    : getStandardAccountPath(addressType, networkName, account);

  const accountNode = rootInfo.root.derivePath(accountPath);
  const rawXprv = accountNode.toBase58();
  const rawXpub = accountNode.neutered().toBase58();
  const slip = getSlip0132ForScriptType(networkName, addressType);

  const slipXprv = slip.prvPrefix === (networkName === 'mainnet' ? 'xprv' : 'tprv')
    ? rawXprv
    : convertExtendedKey(rawXprv, slip.prvPrefix).converted;
  const slipXpub = slip.pubPrefix === (networkName === 'mainnet' ? 'xpub' : 'tpub')
    ? rawXpub
    : convertExtendedKey(rawXpub, slip.pubPrefix).converted;

  const originPath = accountPath.replace(/^m\/?/i, '');
  const originXpub = formatDescriptorOrigin(rootInfo.masterFingerprint, originPath, rawXpub);
  const descFn = addressType === 'p2pkh' ? 'pkh'
    : addressType === 'p2sh-p2wpkh' ? 'sh(wpkh'
    : addressType === 'p2wpkh' ? 'wpkh'
    : 'tr';
  const wrapDesc = (inner) => (descFn === 'sh(wpkh' ? `sh(wpkh(${inner}))` : `${descFn}(${inner})`);

  const receiveDescriptor = addDescriptorChecksum(wrapDesc(`${originXpub}/0/*`));
  const changeDescriptor = addDescriptorChecksum(wrapDesc(`${originXpub}/1/*`));

  const addresses = [];
  for (let i = startIndex; i < startIndex + count; i++) {
    const childPath = `${accountPath}/${change}/${i}`;
    const childNode = rootInfo.root.derivePath(childPath);
    const pubHex = bytesToHex(childNode.publicKey);
    const addrObj = deriveAddressFromPubkey(childNode.publicKey, addressType, networkName, {
      descriptorKeyExpr: formatDescriptorOrigin(rootInfo.masterFingerprint, `${originPath}/${change}/${i}`, addressType === 'p2tr' ? pubHex.slice(2) : pubHex),
    });
    addresses.push({
      index: i,
      change,
      path: childPath,
      address: addrObj.address,
      publicKeyHex: pubHex,
      ...(addressType === 'p2tr' ? { internalPubkeyXOnly: addrObj.internalPubkeyHex, outputPubkeyXOnly: addrObj.outputPubkeyHex } : {}),
      privateKeyHex: childNode.privateKey ? bytesToHex(childNode.privateKey) : null,
      wif: childNode.privateKey ? privateKeyToWif(childNode.privateKey, networkName, true) : null,
      scriptPubKeyHex: addrObj.scriptPubKeyHex,
      descriptor: addrObj.descriptor,
    });
  }

  return {
    standard: addressType === 'p2pkh' ? 'BIP-44' : addressType === 'p2sh-p2wpkh' ? 'BIP-49' : addressType === 'p2wpkh' ? 'BIP-84' : 'BIP-86',
    addressType,
    account,
    accountPath,
    bip32Xprv: rawXprv,
    bip32Xpub: rawXpub,
    slip0132Prv: slipXprv,
    slip0132Pub: slipXpub,
    slip0132PubPrefix: slip.pubPrefix,
    slip0132PrvPrefix: slip.prvPrefix,
    receiveDescriptor,
    changeDescriptor,
    addresses,
  };
}

/**
 * Derive a single key/address at an arbitrary BIP-32 derivation path.
 * @param {object} rootInfo
 * @param {string} derivationPath e.g. "m/84'/0'/0'/0/0" or "m/0'/2147483647'/1/2147483646'"
 * @param {string} [addressType='p2wpkh']
 */
export function derivePath(rootInfo, derivationPath, addressType = 'p2wpkh') {
  const cleanPath = String(derivationPath).trim();
  const networkName = rootInfo.network || 'mainnet';
  const node = cleanPath === 'm' || cleanPath === '' ? rootInfo.root : rootInfo.root.derivePath(cleanPath);
  const type = resolveAddressType(addressType);
  const addrInfo = deriveAddressFromPubkey(node.publicKey, type, networkName);
  const keyDetails = node.privateKey ? formatPrivateKeyDetails(node.privateKey, networkName) : null;
  return {
    path: cleanPath || 'm',
    depth: node.depth,
    index: node.index,
    parentFingerprint:
      typeof node.parentFingerprint === 'number'
        ? bytesToHex(uint32BE(node.parentFingerprint))
        : bytesToHex(node.parentFingerprint),
    fingerprint: bytesToHex(node.fingerprint),
    chainCodeHex: bytesToHex(node.chainCode),
    xprv: node.isNeutered() ? null : node.toBase58(),
    xpub: node.neutered().toBase58(),
    addressType: type,
    address: addrInfo.address,
    scriptPubKeyHex: addrInfo.scriptPubKeyHex,
    descriptor: addrInfo.descriptor,
    publicKeyHex: bytesToHex(node.publicKey),
    privateKeyHex: keyDetails ? keyDetails.privateKey.hex : null,
    wif: keyDetails ? keyDetails.privateKey.wifCompressed : null,
  };
}

/**
 * Derive watch-only receiving/change addresses from ANY extended public key
 * (xpub, ypub, zpub, tpub, upub, vpub, Ypub, Zpub, Upub, Vpub) without touching private keys.
 * @param {string} extPubKey
 * @param {object} [options]
 * @param {string} [options.addressType] Optional override (otherwise inferred from SLIP-0132 prefix)
 * @param {number} [options.change=0]
 * @param {number} [options.startIndex=0]
 * @param {number} [options.count=10]
 * @param {string} [options.network] Optional override ('mainnet'|'testnet'|'signet'|'regtest')
 */
export function deriveWatchOnlyFromXpub(extPubKey, options = {}) {
  const { normalized, info } = normalizeExtendedKeyForBip32(extPubKey);
  if (info.isPrivate) {
    throw new Error('Expected a public extended key (xpub/ypub/zpub/tpub/upub/vpub), got a private key');
  }
  const networkName = options.network || info.network;
  const net = toBitcoinJsNetwork(networkName);
  const node = bip32.fromBase58(normalized, net);
  const addressType = options.addressType
    ? resolveAddressType(options.addressType)
    : (info.scriptTypeHint === 'p2wsh' || info.scriptTypeHint === 'p2sh-p2wsh' ? 'p2wpkh' : info.scriptTypeHint);
  const change = Number(options.change ?? 0);
  const startIndex = Number(options.startIndex ?? 0);
  const count = Number(options.count ?? 10);

  const addresses = [];
  for (let i = startIndex; i < startIndex + count; i++) {
    const child = node.derive(change).derive(i);
    const addr = deriveAddressFromPubkey(child.publicKey, addressType, networkName);
    addresses.push({
      index: i,
      change,
      relativePath: `${change}/${i}`,
      address: addr.address,
      publicKeyHex: bytesToHex(child.publicKey),
      scriptPubKeyHex: addr.scriptPubKeyHex,
    });
  }

  return {
    watchOnly: true,
    extendedKeyPrefix: info.prefix,
    fingerprint: info.fingerprint,
    depth: info.depth,
    network: getNetwork(networkName).name,
    addressType,
    addresses,
  };
}

/**
 * Generate a complete full-featured HD wallet containing BIP-39 seed phrase, BIP-32 root,
 * and derived accounts across BIP-44 (P2PKH), BIP-49 (P2SH-P2WPKH), BIP-84 (P2WPKH), and BIP-86 (P2TR).
 *
 * @param {object} [options]
 * @param {number} [options.words=24]
 * @param {string} [options.language='english']
 * @param {string} [options.passphrase='']
 * @param {string} [options.network='mainnet']
 * @param {string} [options.mnemonic] Optional existing mnemonic to restore
 * @param {string} [options.extraEntropy]
 * @param {string} [options.physicalInput]
 * @param {'dice'|'coin'|'hex'} [options.physicalMode]
 * @param {number} [options.account=0]
 * @param {number} [options.addressCount=3]
 */
export function generateFullHDWallet(options = {}) {
  const networkName = options.network || 'mainnet';
  const mnemonicData = options.mnemonic
    ? null
    : generateMnemonicPhrase({
      words: options.words || 24,
      language: options.language || 'english',
      extraEntropy: options.extraEntropy,
      physicalInput: options.physicalInput,
      physicalMode: options.physicalMode,
    });

  const mnemonic = options.mnemonic || mnemonicData.mnemonic;
  const rootInfo = createRootNode({
    mnemonic,
    passphrase: options.passphrase || '',
    language: options.language || (mnemonicData ? mnemonicData.language : 'auto'),
    network: networkName,
  });

  const account = Number(options.account ?? 0);
  const count = Number(options.addressCount ?? 3);

  const accounts = {
    bip44: deriveAccount(rootInfo, { standard: 'bip44', account, change: 0, startIndex: 0, count }),
    bip49: deriveAccount(rootInfo, { standard: 'bip49', account, change: 0, startIndex: 0, count }),
    bip84: deriveAccount(rootInfo, { standard: 'bip84', account, change: 0, startIndex: 0, count }),
    bip86: deriveAccount(rootInfo, { standard: 'bip86', account, change: 0, startIndex: 0, count }),
  };

  return {
    walletType: 'hd-bip32-bip39',
    createdAt: new Date().toISOString(),
    network: rootInfo.network,
    mnemonic: rootInfo.mnemonicMeta.mnemonic,
    mnemonicLanguage: rootInfo.mnemonicMeta.language,
    wordCount: rootInfo.mnemonicMeta.wordCount,
    entropyHex: rootInfo.mnemonicMeta.entropyHex,
    hasPassphrase: rootInfo.mnemonicMeta.hasPassphrase,
    entropySource: mnemonicData ? mnemonicData.source : 'restored-mnemonic',
    ...(mnemonicData?.warning ? { warning: mnemonicData.warning } : {}),
    seedHex: rootInfo.seedHex,
    masterFingerprint: rootInfo.masterFingerprint,
    rootXprv: rootInfo.xprv,
    rootXpub: rootInfo.xpub,
    accounts,
  };
}
