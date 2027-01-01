import { parentPort, workerData } from 'node:worker_threads';
import { randomBytes } from 'node:crypto';
import { ecc, bitcoin } from './ecc.js';
import { toBitcoinJsNetwork } from './networks.js';
import { privateKeyToWif } from './keys.js';
import { bytesToHex } from './utils.js';

const {
  target,
  matchMode,
  addressType,
  networkName,
  caseSensitive,
  reportInterval,
  maxAttemptsPerWorker,
} = workerData;

const net = toBitcoinJsNetwork(networkName);
const needle = caseSensitive ? target : target.toLowerCase();

function makeAddress(priv) {
  const pub = ecc.pointFromScalar(priv, true);
  if (addressType === 'p2pkh') {
    return { address: bitcoin.payments.p2pkh({ pubkey: pub, network: net }).address, pub };
  }
  if (addressType === 'p2sh-p2wpkh') {
    const p2wpkh = bitcoin.payments.p2wpkh({ pubkey: pub, network: net });
    return { address: bitcoin.payments.p2sh({ redeem: p2wpkh, network: net }).address, pub };
  }
  if (addressType === 'p2tr') {
    return { address: bitcoin.payments.p2tr({ internalPubkey: pub.slice(1, 33), network: net }).address, pub };
  }
  return { address: bitcoin.payments.p2wpkh({ pubkey: pub, network: net }).address, pub };
}

function getPrefixSkip() {
  if (addressType === 'p2tr') {
    return networkName === 'regtest' ? 6 : 4; // bcrt1p vs bc1p/tb1p
  }
  if (addressType === 'p2wpkh') {
    return networkName === 'regtest' ? 6 : 4; // bcrt1q vs bc1q/tb1q
  }
  return 1; // 1 / 3 / m / n / 2
}

function matches(addr) {
  const hay = caseSensitive ? addr : addr.toLowerCase();
  if (matchMode === 'suffix') return hay.endsWith(needle);
  if (matchMode === 'contains') return hay.includes(needle);
  const skip = getPrefixSkip();
  const body = hay.slice(skip);
  return body.startsWith(needle) || hay.startsWith(needle);
}

let attempts = 0;
let batch = 0;
const priv = new Uint8Array(32);

while (true) {
  const rand = randomBytes(32);
  priv.set(rand);
  if (!ecc.isPrivate(priv)) continue;

  attempts++;
  batch++;
  const { address, pub } = makeAddress(priv);

  if (matches(address)) {
    parentPort.postMessage({
      type: 'found',
      attempts,
      address,
      addressType,
      network: networkName,
      privateKeyHex: bytesToHex(priv),
      wif: privateKeyToWif(priv, networkName, true),
      publicKeyHex: bytesToHex(pub),
    });
    break;
  }

  if (batch >= reportInterval) {
    parentPort.postMessage({ type: 'progress', delta: batch });
    batch = 0;
  }

  if (maxAttemptsPerWorker && attempts >= maxAttemptsPerWorker) {
    parentPort.postMessage({ type: 'done', delta: batch, attempts });
    break;
  }
}
