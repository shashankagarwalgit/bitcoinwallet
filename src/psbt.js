import { bitcoin, ecc, ECPair } from './ecc.js';
import { getNetwork, toBitcoinJsNetwork } from './networks.js';
import { taggedHash } from './algorithms.js';
import { parsePrivateKeyAnyFormat } from './keys.js';
import { bytesToHex, hexToBytes } from './utils.js';

/**
 * Create a BIP-341 tweaked Taproot key-path signer from an ECPair / private key.
 * Automatically negates the secret scalar if the internal pubkey has odd Y parity.
 */
export function createTaprootTweakedSigner(privateKeyBytes, networkName = 'mainnet', merkleRoot) {
  const net = toBitcoinJsNetwork(networkName);
  const rawPub = ecc.pointFromScalar(privateKeyBytes, true);
  const xOnly = rawPub.slice(1, 33);
  const negated = rawPub[0] === 0x03 ? ecc.privateNegate(privateKeyBytes) : privateKeyBytes;
  const tweakPayload = merkleRoot ? new Uint8Array([...xOnly, ...merkleRoot]) : xOnly;
  const tweak = taggedHash('TapTweak', tweakPayload);
  const tweakedPriv = ecc.privateAdd(negated, tweak);
  if (!tweakedPriv) throw new Error('Invalid Taproot tweaked private key');
  return ECPair.fromPrivateKey(tweakedPriv, { network: net });
}

/**
 * Create an unsigned BIP-174 PSBT from structured inputs & outputs.
 * Supports P2PKH (requires nonWitnessUtxo hex), P2SH-P2WPKH, P2WPKH, P2TR key-path,
 * and multisig P2SH / P2SH-P2WSH / P2WSH inputs.
 *
 * @param {object} params
 * @param {string} [params.network='mainnet']
 * @param {number} [params.version=2]
 * @param {number} [params.locktime=0]
 * @param {Array<object>} params.inputs
 * @param {Array<{ address?: string, script?: string, value: number | bigint | string }>} params.outputs
 */
export function createPsbt(params) {
  const networkName = params.network || 'mainnet';
  const net = toBitcoinJsNetwork(networkName);
  const psbt = new bitcoin.Psbt({ network: net });

  if (params.version !== undefined) psbt.setVersion(Number(params.version));
  if (params.locktime !== undefined) psbt.setLocktime(Number(params.locktime));

  for (const inp of params.inputs || []) {
    const entry = {
      hash: inp.txid,
      index: Number(inp.vout),
      ...(inp.sequence !== undefined ? { sequence: Number(inp.sequence) } : {}),
    };
    if (inp.nonWitnessUtxoHex) {
      entry.nonWitnessUtxo = hexToBytes(inp.nonWitnessUtxoHex);
    }
    if (inp.witnessUtxo) {
      const script = inp.witnessUtxo.scriptHex
        ? hexToBytes(inp.witnessUtxo.scriptHex)
        : bitcoin.address.toOutputScript(inp.witnessUtxo.address, net);
      entry.witnessUtxo = {
        script,
        value: BigInt(inp.witnessUtxo.value),
      };
    }
    if (inp.redeemScriptHex) entry.redeemScript = hexToBytes(inp.redeemScriptHex);
    if (inp.witnessScriptHex) entry.witnessScript = hexToBytes(inp.witnessScriptHex);
    if (inp.tapInternalKeyHex) entry.tapInternalKey = hexToBytes(inp.tapInternalKeyHex);
    if (inp.bip32Derivation) {
      entry.bip32Derivation = inp.bip32Derivation.map((d) => ({
        masterFingerprint: hexToBytes(d.masterFingerprint),
        path: d.path,
        pubkey: hexToBytes(d.pubkeyHex),
      }));
    }
    psbt.addInput(entry);
  }

  for (const out of params.outputs || []) {
    const value = BigInt(out.value);
    if (out.address) {
      psbt.addOutput({ address: out.address, value });
    } else if (out.scriptHex) {
      psbt.addOutput({ script: hexToBytes(out.scriptHex), value });
    } else {
      throw new Error('Each PSBT output must specify address or scriptHex');
    }
  }

  return {
    network: getNetwork(networkName).name,
    psbtBase64: psbt.toBase64(),
    psbtHex: psbt.toHex(),
    inputCount: psbt.inputCount,
    outputCount: psbt.txOutputs.length,
  };
}

/**
 * Inspect an existing PSBT (Base64 or Hex) without exposing private keys.
 * @param {string} psbtStr Base64 or hex PSBT
 * @param {string} [networkName='mainnet']
 */
export function inspectPsbt(psbtStr, networkName = 'mainnet') {
  const clean = String(psbtStr).trim();
  const net = toBitcoinJsNetwork(networkName);
  const psbt = /^[0-9a-fA-F]+$/.test(clean)
    ? bitcoin.Psbt.fromHex(clean, { network: net })
    : bitcoin.Psbt.fromBase64(clean, { network: net });

  let totalInputSats = 0n;
  let allInputsHaveValue = true;

  const inputs = psbt.data.inputs.map((inp, idx) => {
    const txIn = psbt.txInputs[idx];
    const txid = bytesToHex(new Uint8Array(txIn.hash).reverse());
    let value = null;
    let scriptPubKeyHex = null;
    if (inp.witnessUtxo) {
      value = inp.witnessUtxo.value;
      scriptPubKeyHex = bytesToHex(inp.witnessUtxo.script);
    } else if (inp.nonWitnessUtxo) {
      const prevTx = bitcoin.Transaction.fromBuffer(inp.nonWitnessUtxo);
      const prevOut = prevTx.outs[txIn.index];
      if (prevOut) {
        value = prevOut.value;
        scriptPubKeyHex = bytesToHex(prevOut.script);
      }
    }
    if (value !== null) totalInputSats += BigInt(value);
    else allInputsHaveValue = false;

    return {
      index: idx,
      txid,
      vout: txIn.index,
      sequence: txIn.sequence,
      valueSats: value !== null ? String(value) : null,
      scriptPubKeyHex,
      hasWitnessUtxo: Boolean(inp.witnessUtxo),
      hasNonWitnessUtxo: Boolean(inp.nonWitnessUtxo),
      hasRedeemScript: Boolean(inp.redeemScript),
      hasWitnessScript: Boolean(inp.witnessScript),
      hasTapInternalKey: Boolean(inp.tapInternalKey),
      partialSignaturesCount: inp.partialSig ? inp.partialSig.length : 0,
      hasTapKeySig: Boolean(inp.tapKeySig),
      isFinalized: Boolean(inp.finalScriptSig || inp.finalScriptWitness),
    };
  });

  let totalOutputSats = 0n;
  const outputs = psbt.txOutputs.map((out, idx) => {
    const val = BigInt(out.value);
    totalOutputSats += val;
    let address = null;
    try {
      address = bitcoin.address.fromOutputScript(out.script, net);
    } catch {
      address = null;
    }
    return {
      index: idx,
      address,
      scriptPubKeyHex: bytesToHex(out.script),
      valueSats: String(val),
    };
  });

  const feeSats = allInputsHaveValue ? totalInputSats - totalOutputSats : null;

  return {
    network: getNetwork(networkName).name,
    version: psbt.version,
    locktime: psbt.locktime,
    inputCount: inputs.length,
    outputCount: outputs.length,
    totalInputSats: allInputsHaveValue ? String(totalInputSats) : null,
    totalOutputSats: String(totalOutputSats),
    feeSats: feeSats !== null ? String(feeSats) : null,
    inputs,
    outputs,
  };
}

/**
 * Sign one or all matching inputs of a PSBT using a WIF/hex/mini private key.
 * Automatically handles Taproot key-path tweaking when tapInternalKey is present on an input.
 *
 * @param {string} psbtStr Base64 or Hex PSBT
 * @param {string | Uint8Array} privateKeyInput
 * @param {object} [options]
 * @param {string} [options.network='mainnet']
 * @param {number[]} [options.inputIndices] Optional specific input indices to sign
 * @param {boolean} [options.finalize=false] Finalize and extract raw tx if complete
 */
export function signPsbt(psbtStr, privateKeyInput, options = {}) {
  const parsed = typeof privateKeyInput === 'string'
    ? parsePrivateKeyAnyFormat(privateKeyInput, 'auto')
    : { privateKey: new Uint8Array(privateKeyInput), compressed: true };
  const networkName = options.network || parsed.network || 'mainnet';
  const net = toBitcoinJsNetwork(networkName);
  const clean = String(psbtStr).trim();
  const psbt = /^[0-9a-fA-F]+$/.test(clean)
    ? bitcoin.Psbt.fromHex(clean, { network: net })
    : bitcoin.Psbt.fromBase64(clean, { network: net });

  const ecdsaSigner = ECPair.fromPrivateKey(parsed.privateKey, { network: net, compressed: parsed.compressed ?? true });
  const taprootSigner = createTaprootTweakedSigner(parsed.privateKey, networkName);
  const rawXOnlyHex = bytesToHex(ecc.xOnlyPointFromScalar(parsed.privateKey));

  const indices = options.inputIndices || Array.from({ length: psbt.inputCount }, (_, i) => i);
  const signedIndices = [];

  for (const idx of indices) {
    const inp = psbt.data.inputs[idx];
    if (!inp) continue;
    try {
      if (inp.tapInternalKey && bytesToHex(inp.tapInternalKey) === rawXOnlyHex) {
        psbt.signInput(idx, taprootSigner);
      } else {
        psbt.signInput(idx, ecdsaSigner);
      }
      signedIndices.push(idx);
    } catch {
      // Skip inputs that don't belong to this key when signing all inputs
      if (options.inputIndices) {
        throw new Error(`Failed to sign input #${idx} with provided private key`);
      }
    }
  }

  if (signedIndices.length === 0) {
    throw new Error('No PSBT inputs matched the provided private key');
  }

  const result = {
    signedIndices,
    psbtBase64: psbt.toBase64(),
    psbtHex: psbt.toHex(),
    finalized: false,
  };

  if (options.finalize) {
    psbt.finalizeAllInputs();
    const tx = psbt.extractTransaction();
    result.finalized = true;
    result.txHex = tx.toHex();
    result.txid = tx.getId();
    result.vsize = tx.virtualSize();
    result.weight = tx.weight();
  }

  return result;
}

/**
 * Combine multiple partially signed PSBTs (e.g., from independent multisig cosigners).
 * @param {string[]} psbtStrings
 * @param {string} [networkName='mainnet']
 */
export function combinePsbts(psbtStrings, networkName = 'mainnet') {
  if (!Array.isArray(psbtStrings) || psbtStrings.length < 2) {
    throw new Error('Need at least 2 PSBTs to combine');
  }
  const net = toBitcoinJsNetwork(networkName);
  const parsed = psbtStrings.map((s) => {
    const clean = String(s).trim();
    return /^[0-9a-fA-F]+$/.test(clean)
      ? bitcoin.Psbt.fromHex(clean, { network: net })
      : bitcoin.Psbt.fromBase64(clean, { network: net });
  });
  const base = parsed[0];
  base.combine(...parsed.slice(1));
  return {
    psbtBase64: base.toBase64(),
    psbtHex: base.toHex(),
  };
}

/**
 * Finalize a fully-signed PSBT and extract the broadcast-ready raw transaction hex + TXID/vsize/fee.
 * @param {string} psbtStr
 * @param {string} [networkName='mainnet']
 */
export function finalizePsbt(psbtStr, networkName = 'mainnet') {
  const clean = String(psbtStr).trim();
  const net = toBitcoinJsNetwork(networkName);
  const psbt = /^[0-9a-fA-F]+$/.test(clean)
    ? bitcoin.Psbt.fromHex(clean, { network: net })
    : bitcoin.Psbt.fromBase64(clean, { network: net });

  const infoBefore = inspectPsbt(clean, networkName);
  psbt.finalizeAllInputs();
  const tx = psbt.extractTransaction();
  const vsize = tx.virtualSize();
  const feeSats = infoBefore.feeSats !== null ? BigInt(infoBefore.feeSats) : null;
  const feeRateSatPerVb = feeSats !== null ? Number((Number(feeSats) / vsize).toFixed(2)) : null;

  return {
    txid: tx.getId(),
    txHex: tx.toHex(),
    byteLength: tx.byteLength(),
    weight: tx.weight(),
    vsize,
    feeSats: feeSats !== null ? String(feeSats) : null,
    feeRateSatPerVb,
  };
}

/**
 * Estimate Bitcoin transaction virtual size (vbytes) and miner fee across script types.
 * Uses standard Bitcoin Core input/output weight formulas.
 */
export function estimateTransactionFee(options = {}) {
  const inputs = Number(options.inputs ?? 1);
  const outputs = Number(options.outputs ?? 2);
  const inputType = String(options.inputType || 'p2wpkh').toLowerCase();
  const outputType = String(options.outputType || inputType).toLowerCase();
  const feeRate = Number(options.feeRateSatPerVb ?? 10);
  const m = Number(options.m ?? 2);
  const n = Number(options.n ?? 3);

  const isSegwit = !['p2pkh', 'p2sh-multisig'].includes(inputType);
  const overhead = isSegwit ? 10.5 : 10;

  let inputVBytes;
  if (inputType === 'p2pkh') inputVBytes = 148;
  else if (inputType === 'p2sh-p2wpkh') inputVBytes = 91;
  else if (inputType === 'p2wpkh') inputVBytes = 68;
  else if (inputType === 'p2tr') inputVBytes = 57.5;
  else if (inputType === 'p2sh-multisig') inputVBytes = 41 + Math.ceil((1 + m * 73 + n * 34 + 3));
  else if (inputType === 'p2sh-p2wsh-multisig') inputVBytes = 76 + (m * 73 + n * 34 + 4) / 4;
  else if (inputType === 'p2wsh-multisig') inputVBytes = 41 + (m * 73 + n * 34 + 4) / 4;
  else inputVBytes = 68;

  const outSizes = {
    p2pkh: 34,
    'p2sh-p2wpkh': 32,
    'p2sh-multisig': 32,
    'p2sh-p2wsh-multisig': 32,
    p2wpkh: 31,
    'p2wsh-multisig': 43,
    p2tr: 43,
  };
  const outputVBytes = outSizes[outputType] ?? 31;
  const totalVBytes = Math.ceil(overhead + inputs * inputVBytes + outputs * outputVBytes);
  const feeSats = Math.ceil(totalVBytes * feeRate);

  return {
    inputType,
    outputType,
    inputs,
    outputs,
    feeRateSatPerVb: feeRate,
    estimatedVBytes: totalVBytes,
    estimatedFeeSats: feeSats,
    estimatedFeeBtc: (feeSats / 1e8).toFixed(8),
  };
}
