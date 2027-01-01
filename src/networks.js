/**
 * Bitcoin network definitions and SLIP-0132 extended key version bytes.
 */

export const SLIP0132_VERSIONS = {
  mainnet: {
    xpub: { public: 0x0488b21e, private: 0x0488ade4, scriptType: 'p2pkh', purpose: 44, label: 'BIP-44 Legacy (xpub/xprv)' },
    ypub: { public: 0x049d7cb2, private: 0x049d7878, scriptType: 'p2sh-p2wpkh', purpose: 49, label: 'BIP-49 Nested SegWit (ypub/yprv)' },
    zpub: { public: 0x04b24746, private: 0x04b2430c, scriptType: 'p2wpkh', purpose: 84, label: 'BIP-84 Native SegWit (zpub/zprv)' },
    Ypub: { public: 0x0295b43f, private: 0x0295b005, scriptType: 'p2sh-p2wsh', purpose: 48, label: 'BIP-48 Multisig Nested SegWit (Ypub/Yprv)' },
    Zpub: { public: 0x02aa7ed3, private: 0x02aa7a99, scriptType: 'p2wsh', purpose: 48, label: 'BIP-48 Multisig Native SegWit (Zpub/Zprv)' },
  },
  testnet: {
    tpub: { public: 0x043587cf, private: 0x04358394, scriptType: 'p2pkh', purpose: 44, label: 'BIP-44 Legacy Testnet (tpub/tprv)' },
    upub: { public: 0x044a5262, private: 0x044a4e28, scriptType: 'p2sh-p2wpkh', purpose: 49, label: 'BIP-49 Nested SegWit Testnet (upub/uprv)' },
    vpub: { public: 0x045f1cf6, private: 0x045f18bc, scriptType: 'p2wpkh', purpose: 84, label: 'BIP-84 Native SegWit Testnet (vpub/vprv)' },
    Upub: { public: 0x024289ef, private: 0x024285b5, scriptType: 'p2sh-p2wsh', purpose: 48, label: 'BIP-48 Multisig Nested SegWit Testnet (Upub/Uprv)' },
    Vpub: { public: 0x02575483, private: 0x02575048, scriptType: 'p2wsh', purpose: 48, label: 'BIP-48 Multisig Native SegWit Testnet (Vpub/Vprv)' },
  },
};

export const VERSION_PREFIX_MAP = {
  // Mainnet
  0x0488b21e: { prefix: 'xpub', isPrivate: false, network: 'mainnet', scriptType: 'p2pkh', purpose: 44 },
  0x0488ade4: { prefix: 'xprv', isPrivate: true, network: 'mainnet', scriptType: 'p2pkh', purpose: 44 },
  0x049d7cb2: { prefix: 'ypub', isPrivate: false, network: 'mainnet', scriptType: 'p2sh-p2wpkh', purpose: 49 },
  0x049d7878: { prefix: 'yprv', isPrivate: true, network: 'mainnet', scriptType: 'p2sh-p2wpkh', purpose: 49 },
  0x04b24746: { prefix: 'zpub', isPrivate: false, network: 'mainnet', scriptType: 'p2wpkh', purpose: 84 },
  0x04b2430c: { prefix: 'zprv', isPrivate: true, network: 'mainnet', scriptType: 'p2wpkh', purpose: 84 },
  0x0295b43f: { prefix: 'Ypub', isPrivate: false, network: 'mainnet', scriptType: 'p2sh-p2wsh', purpose: 48 },
  0x0295b005: { prefix: 'Yprv', isPrivate: true, network: 'mainnet', scriptType: 'p2sh-p2wsh', purpose: 48 },
  0x02aa7ed3: { prefix: 'Zpub', isPrivate: false, network: 'mainnet', scriptType: 'p2wsh', purpose: 48 },
  0x02aa7a99: { prefix: 'Zprv', isPrivate: true, network: 'mainnet', scriptType: 'p2wsh', purpose: 48 },
  // Testnet / Signet / Regtest
  0x043587cf: { prefix: 'tpub', isPrivate: false, network: 'testnet', scriptType: 'p2pkh', purpose: 44 },
  0x04358394: { prefix: 'tprv', isPrivate: true, network: 'testnet', scriptType: 'p2pkh', purpose: 44 },
  0x044a5262: { prefix: 'upub', isPrivate: false, network: 'testnet', scriptType: 'p2sh-p2wpkh', purpose: 49 },
  0x044a4e28: { prefix: 'uprv', isPrivate: true, network: 'testnet', scriptType: 'p2sh-p2wpkh', purpose: 49 },
  0x045f1cf6: { prefix: 'vpub', isPrivate: false, network: 'testnet', scriptType: 'p2wpkh', purpose: 84 },
  0x045f18bc: { prefix: 'vprv', isPrivate: true, network: 'testnet', scriptType: 'p2wpkh', purpose: 84 },
  0x024289ef: { prefix: 'Upub', isPrivate: false, network: 'testnet', scriptType: 'p2sh-p2wsh', purpose: 48 },
  0x024285b5: { prefix: 'Uprv', isPrivate: true, network: 'testnet', scriptType: 'p2sh-p2wsh', purpose: 48 },
  0x02575483: { prefix: 'Vpub', isPrivate: false, network: 'testnet', scriptType: 'p2wsh', purpose: 48 },
  0x02575048: { prefix: 'Vprv', isPrivate: true, network: 'testnet', scriptType: 'p2wsh', purpose: 48 },
};

const NETWORKS = {
  mainnet: {
    name: 'mainnet',
    label: 'Bitcoin Mainnet',
    messagePrefix: '\x18Bitcoin Signed Message:\n',
    bech32: 'bc',
    bip32: { public: 0x0488b21e, private: 0x0488ade4 },
    pubKeyHash: 0x00,
    scriptHash: 0x05,
    wif: 0x80,
    coinType: 0,
    slip0132Group: 'mainnet',
    isTest: false,
  },
  testnet: {
    name: 'testnet',
    label: 'Bitcoin Testnet (Testnet3/4)',
    messagePrefix: '\x18Bitcoin Signed Message:\n',
    bech32: 'tb',
    bip32: { public: 0x043587cf, private: 0x04358394 },
    pubKeyHash: 0x6f,
    scriptHash: 0xc4,
    wif: 0xef,
    coinType: 1,
    slip0132Group: 'testnet',
    isTest: true,
  },
  signet: {
    name: 'signet',
    label: 'Bitcoin Signet',
    messagePrefix: '\x18Bitcoin Signed Message:\n',
    bech32: 'tb',
    bip32: { public: 0x043587cf, private: 0x04358394 },
    pubKeyHash: 0x6f,
    scriptHash: 0xc4,
    wif: 0xef,
    coinType: 1,
    slip0132Group: 'testnet',
    isTest: true,
  },
  regtest: {
    name: 'regtest',
    label: 'Bitcoin Regtest',
    messagePrefix: '\x18Bitcoin Signed Message:\n',
    bech32: 'bcrt',
    bip32: { public: 0x043587cf, private: 0x04358394 },
    pubKeyHash: 0x6f,
    scriptHash: 0xc4,
    wif: 0xef,
    coinType: 1,
    slip0132Group: 'testnet',
    isTest: true,
  },
};

/**
 * Resolve a network config by name or alias.
 * @param {string} [name='mainnet']
 */
export function getNetwork(name = 'mainnet') {
  const key = String(name || 'mainnet').toLowerCase().trim();
  const alias = key === 'bitcoin' || key === 'main' || key === 'btc' ? 'mainnet'
    : key === 'test' || key === 'testnet3' || key === 'testnet4' ? 'testnet'
    : key;
  const net = NETWORKS[alias];
  if (!net) {
    throw new Error(`Unknown network "${name}". Supported: mainnet, testnet, signet, regtest`);
  }
  return net;
}

/**
 * Return bitcoinjs-lib compatible network object.
 * @param {string | object} network
 */
export function toBitcoinJsNetwork(network = 'mainnet') {
  const net = typeof network === 'string' ? getNetwork(network) : network;
  return {
    messagePrefix: net.messagePrefix,
    bech32: net.bech32,
    bip32: net.bip32,
    pubKeyHash: net.pubKeyHash,
    scriptHash: net.scriptHash,
    wif: net.wif,
  };
}

export function listNetworks() {
  return Object.values(NETWORKS).map((n) => ({
    name: n.name,
    label: n.label,
    bech32: n.bech32,
    coinType: n.coinType,
    isTest: n.isTest,
  }));
}

/**
 * Map BIP purpose / script type to SLIP-0132 version bytes for a network.
 * @param {string} networkName
 * @param {string} scriptType
 */
export function getSlip0132ForScriptType(networkName, scriptType) {
  const net = getNetwork(networkName);
  const group = SLIP0132_VERSIONS[net.slip0132Group];
  const st = String(scriptType || 'p2wpkh').toLowerCase();
  if (net.slip0132Group === 'mainnet') {
    if (st === 'p2sh-p2wpkh' || st === 'bip49' || st === 'nested-segwit') return { ...group.ypub, pubPrefix: 'ypub', prvPrefix: 'yprv' };
    if (st === 'p2wpkh' || st === 'bip84' || st === 'native-segwit' || st === 'segwit') return { ...group.zpub, pubPrefix: 'zpub', prvPrefix: 'zprv' };
    if (st === 'p2sh-p2wsh') return { ...group.Ypub, pubPrefix: 'Ypub', prvPrefix: 'Yprv' };
    if (st === 'p2wsh') return { ...group.Zpub, pubPrefix: 'Zpub', prvPrefix: 'Zprv' };
    return { ...group.xpub, pubPrefix: 'xpub', prvPrefix: 'xprv' };
  }
  if (st === 'p2sh-p2wpkh' || st === 'bip49' || st === 'nested-segwit') return { ...group.upub, pubPrefix: 'upub', prvPrefix: 'uprv' };
  if (st === 'p2wpkh' || st === 'bip84' || st === 'native-segwit' || st === 'segwit') return { ...group.vpub, pubPrefix: 'vpub', prvPrefix: 'vprv' };
  if (st === 'p2sh-p2wsh') return { ...group.Upub, pubPrefix: 'Upub', prvPrefix: 'Uprv' };
  if (st === 'p2wsh') return { ...group.Vpub, pubPrefix: 'Vpub', prvPrefix: 'Vprv' };
  return { ...group.tpub, pubPrefix: 'tpub', prvPrefix: 'tprv' };
}

/**
 * Look up SLIP-0132 target version entry by prefix string (e.g. 'zpub', 'ypub', 'Vprv').
 * @param {string} targetPrefix
 */
export function getSlip0132ByPrefix(targetPrefix) {
  for (const [verHex, info] of Object.entries(VERSION_PREFIX_MAP)) {
    if (info.prefix === targetPrefix) {
      return { version: Number(verHex), ...info };
    }
  }
  throw new Error(`Unknown extended key prefix "${targetPrefix}". Supported: xpub/xprv, ypub/yprv, zpub/zprv, Ypub/Yprv, Zpub/Zprv, tpub/tprv, upub/uprv, vpub/vprv, Upub/Uprv, Vpub/Vprv`);
}
