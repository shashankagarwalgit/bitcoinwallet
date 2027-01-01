import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  generatePrivateKeyBytes,
  generateMiniPrivateKey,
  parseMiniPrivateKey,
  generateSingleKeyWallet,
  parsePrivateKeyAnyFormat,
  inspectAddress,
  isValidBitcoinAddress,
  generateFullHDWallet,
  deriveWatchOnlyFromXpub,
  generateMultisigVault,
  deriveMultisigFromXpubs,
  createMultisigAddress,
  signBitcoinMessage,
  verifyBitcoinMessage,
  signSchnorrMessage,
  verifySchnorrMessage,
  signEcdsaMessage,
  verifyEcdsaMessage,
  createPsbt,
  inspectPsbt,
  signPsbt,
  combinePsbts,
  finalizePsbt,
  estimateTransactionFee,
  runAlgorithm,
  getAlgorithmOverview,
  buildBip21Uri,
  generateQrSvg,
  generateVanityAddress,
  validateVanityPattern,
  bytesToHex,
  hexToBytes,
} from '../src/index.js';

describe('Keys, Addresses, Multisig, Signing, PSBT, Algorithms, QR & Vanity', () => {
  it('generates single keypair with ALL formats and ALL 6 address types', () => {
    const priv = generatePrivateKeyBytes();
    const w = generateSingleKeyWallet(priv, 'mainnet');

    assert.equal(w.privateKey.hex.length, 64);
    assert.ok(w.privateKey.wifCompressed.startsWith('K') || w.privateKey.wifCompressed.startsWith('L'));
    assert.ok(w.privateKey.wifUncompressed.startsWith('5'));
    assert.equal(w.publicKey.compressed.length, 66);
    assert.equal(w.publicKey.uncompressed.length, 130);
    assert.equal(w.publicKey.xOnly.length, 64);

    assert.ok(w.addresses.p2pkh.address.startsWith('1'));
    assert.ok(w.addresses.p2pkhUncompressed.address.startsWith('1'));
    assert.ok(w.addresses.p2shP2wpkh.address.startsWith('3'));
    assert.ok(w.addresses.p2wpkh.address.startsWith('bc1q'));
    assert.ok(w.addresses.p2tr.address.startsWith('bc1p'));
    assert.equal(w.addresses.p2pk.address, null);
    assert.ok(w.addresses.p2pk.scriptPubKeyAsm.endsWith('OP_CHECKSIG'));

    // Round-trip decimal / binary / WIF imports
    assert.equal(bytesToHex(parsePrivateKeyAnyFormat(w.privateKey.decimal, 'decimal').privateKey), w.privateKey.hex);
    assert.equal(bytesToHex(parsePrivateKeyAnyFormat(w.privateKey.binary, 'binary').privateKey), w.privateKey.hex);
    assert.equal(bytesToHex(parsePrivateKeyAnyFormat(w.privateKey.wifCompressed, 'wif').privateKey), w.privateKey.hex);

    // Address validator & inspector
    for (const key of ['p2pkh', 'p2shP2wpkh', 'p2wpkh', 'p2tr']) {
      const addr = w.addresses[key].address;
      const insp = inspectAddress(addr);
      assert.equal(insp.valid, true);
      assert.equal(isValidBitcoinAddress(addr, 'mainnet'), true);
      assert.equal(isValidBitcoinAddress(addr, 'testnet'), false);
    }

    // Invalid address checksum rejected
    assert.equal(inspectAddress('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyx').valid, false);
  });

  it('supports Casascius mini private key generation & parsing', () => {
    const m = generateMiniPrivateKey(30);
    assert.ok(m.miniKey.startsWith('S') && m.miniKey.length === 30);
    const parsed = parseMiniPrivateKey(m.miniKey);
    assert.equal(bytesToHex(parsed), m.privateKeyHex);
  });

  it('derives matching watch-only addresses from zpub / xpub / ypub', () => {
    const hd = generateFullHDWallet({ words: 12, network: 'mainnet', addressCount: 3 });
    const wo = deriveWatchOnlyFromXpub(hd.accounts.bip84.slip0132Pub, { count: 3, change: 0 });
    assert.equal(wo.watchOnly, true);
    assert.equal(wo.addressType, 'p2wpkh');
    assert.deepEqual(
      wo.addresses.map((a) => a.address),
      hd.accounts.bip84.addresses.map((a) => a.address),
    );
  });

  it('generates M-of-N multisig vaults for P2SH, P2SH-P2WSH, P2WSH, and P2TR multi_a', () => {
    for (const scriptType of ['p2sh', 'p2sh-p2wsh', 'p2wsh', 'p2tr-multi-a']) {
      const vault = generateMultisigVault({
        m: 2,
        n: 3,
        scriptType,
        network: 'mainnet',
        words: 12,
        addressCount: 2,
      });
      assert.equal(vault.quorum, '2-of-3');
      assert.equal(vault.cosigners.length, 3);
      assert.equal(vault.addresses.length, 2);
      assert.ok(vault.receiveDescriptor.includes('#'));
      assert.ok(vault.bsms.startsWith('BSMS 1.0'));

      if (scriptType === 'p2wsh') assert.ok(vault.addresses[0].address.startsWith('bc1q'));
      if (scriptType === 'p2sh' || scriptType === 'p2sh-p2wsh') assert.ok(vault.addresses[0].address.startsWith('3'));
      if (scriptType === 'p2tr-multi-a') assert.ok(vault.addresses[0].address.startsWith('bc1p'));

      // Coordinator watch-only xpub derivation produces identical addresses!
      const coord = deriveMultisigFromXpubs({
        m: 2,
        scriptType,
        network: 'mainnet',
        count: 2,
        cosigners: vault.cosigners.map((c) => ({ xpub: c.xpub, fingerprint: c.masterFingerprint, derivationPath: c.derivationPath })),
      });
      assert.deepEqual(
        coord.addresses.map((a) => a.address),
        vault.addresses.map((a) => a.address),
      );
    }

    // Reversed pubkeys produce identical BIP-67 sorted multisig address
    const k1 = generateSingleKeyWallet(generatePrivateKeyBytes()).publicKey.compressed;
    const k2 = generateSingleKeyWallet(generatePrivateKeyBytes()).publicKey.compressed;
    const a = createMultisigAddress({ m: 2, pubkeys: [k1, k2], scriptType: 'p2wsh', sortKeys: true });
    const b = createMultisigAddress({ m: 2, pubkeys: [k2, k1], scriptType: 'p2wsh', sortKeys: true });
    assert.equal(a.address, b.address);
  });

  it('signs and verifies BIP-137 (all modes), BIP-340 Schnorr, and ECDSA messages', () => {
    const w = generateSingleKeyWallet(generatePrivateKeyBytes(), 'mainnet');
    const msg = 'Proof of reserves check — 2027-01-01';

    for (const mode of ['p2pkh', 'p2pkh-uncompressed', 'p2sh-p2wpkh', 'p2wpkh']) {
      const signed = signBitcoinMessage(msg, w.privateKey.hex, { addressType: mode, network: 'mainnet' });
      const check = verifyBitcoinMessage(msg, signed.address, signed.signatureBase64);
      assert.equal(check.valid, true, `BIP-137 failed for ${mode}`);
      const bad = verifyBitcoinMessage(msg + '!', signed.address, signed.signatureBase64);
      assert.equal(bad.valid, false);
    }

    // Schnorr BIP-340
    const s = signSchnorrMessage(msg, w.privateKey.hex);
    assert.equal(s.signatureBytes, 64);
    assert.equal(verifySchnorrMessage(msg, s.publicKeyXOnlyHex, s.signatureHex).valid, true);
    assert.equal(verifySchnorrMessage(msg + 'x', s.publicKeyXOnlyHex, s.signatureHex).valid, false);

    // Raw ECDSA
    const e = signEcdsaMessage(msg, w.privateKey.hex);
    assert.equal(verifyEcdsaMessage(msg, e.publicKeyCompressedHex, e.signatureCompactHex).valid, true);
    assert.equal(verifyEcdsaMessage(msg + 'x', e.publicKeyCompressedHex, e.signatureCompactHex).valid, false);
  });

  it('builds, inspects, signs, combines, and finalizes PSBTs (P2WPKH, P2TR, 2-of-3 P2WSH)', () => {
    const fakeTxid = '11'.repeat(32);

    // 1. Single-sig P2WPKH
    const w1 = generateSingleKeyWallet(generatePrivateKeyBytes(), 'mainnet');
    const psbt1 = createPsbt({
      network: 'mainnet',
      inputs: [
        {
          txid: fakeTxid,
          vout: 0,
          witnessUtxo: { address: w1.addresses.p2wpkh.address, value: 100000n },
        },
      ],
      outputs: [{ address: w1.addresses.p2tr.address, value: 98000n }],
    });
    const insp1 = inspectPsbt(psbt1.psbtBase64, 'mainnet');
    assert.equal(insp1.feeSats, '2000');
    const signed1 = signPsbt(psbt1.psbtBase64, w1.privateKey.wifCompressed, { network: 'mainnet', finalize: true });
    assert.equal(signed1.finalized, true);
    assert.ok(signed1.txHex.length > 100);
    assert.equal(signed1.txid.length, 64);

    // 2. Single-sig P2TR key-path spend
    const psbtTr = createPsbt({
      network: 'mainnet',
      inputs: [
        {
          txid: fakeTxid,
          vout: 1,
          witnessUtxo: { address: w1.addresses.p2tr.address, value: 50000n },
          tapInternalKeyHex: w1.publicKey.xOnly,
        },
      ],
      outputs: [{ address: w1.addresses.p2wpkh.address, value: 49000n }],
    });
    const signedTr = signPsbt(psbtTr.psbtBase64, w1.privateKey.hex, { network: 'mainnet', finalize: true });
    assert.equal(signedTr.finalized, true);
    assert.ok(signedTr.vsize > 0);

    // 3. 2-of-3 P2WSH multisig partial signing + combine + finalize
    const k1 = generateSingleKeyWallet(generatePrivateKeyBytes(), 'mainnet');
    const k2 = generateSingleKeyWallet(generatePrivateKeyBytes(), 'mainnet');
    const k3 = generateSingleKeyWallet(generatePrivateKeyBytes(), 'mainnet');
    const ms = createMultisigAddress({
      m: 2,
      pubkeys: [k1.publicKey.compressed, k2.publicKey.compressed, k3.publicKey.compressed],
      scriptType: 'p2wsh',
      network: 'mainnet',
    });
    const psbtMs = createPsbt({
      network: 'mainnet',
      inputs: [
        {
          txid: fakeTxid,
          vout: 2,
          witnessUtxo: { address: ms.address, value: 200000n },
          witnessScriptHex: ms.witnessScriptHex,
        },
      ],
      outputs: [{ address: k1.addresses.p2wpkh.address, value: 195000n }],
    });
    const part1 = signPsbt(psbtMs.psbtBase64, k1.privateKey.wifCompressed, { network: 'mainnet' });
    const part2 = signPsbt(psbtMs.psbtBase64, k3.privateKey.wifCompressed, { network: 'mainnet' });
    const combined = combinePsbts([part1.psbtBase64, part2.psbtBase64], 'mainnet');
    const fin = finalizePsbt(combined.psbtBase64, 'mainnet');
    assert.equal(fin.feeSats, '5000');
    assert.ok(fin.txHex.length > 200);

    // Fee estimator sanity check
    const fee = estimateTransactionFee({ inputType: 'p2wpkh', outputType: 'p2wpkh', inputs: 1, outputs: 2, feeRateSatPerVb: 10 });
    assert.ok(fee.estimatedVBytes > 100 && fee.estimatedFeeSats === fee.estimatedVBytes * 10);
  });

  it('executes cryptographic algorithms accurately', () => {
    assert.equal(
      runAlgorithm('sha256', 'abc').outputHex,
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    assert.equal(
      runAlgorithm('hash160', '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', { encoding: 'hex' }).outputHex,
      '751e76e8199196d454941c45d1b3a323f1433bd6',
    );
    const b32 = runAlgorithm('bech32-encode', '751e76e8199196d454941c45d1b3a323f1433bd6', { hrp: 'bc' });
    assert.equal(b32.output, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
    assert.equal(runAlgorithm('bech32-decode', b32.output).variant, 'bech32');
    assert.ok(runAlgorithm('tagged-hash', '00', { encoding: 'hex', tag: 'TapTweak' }).outputHex.length === 64);
    assert.ok(getAlgorithmOverview().addressStandards.length === 4);
  });

  it('generates BIP-21 URIs and inline SVG QR codes', async () => {
    const uri = buildBip21Uri('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', { amount: '0.05', label: 'Lab' });
    assert.equal(uri, 'bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.05&label=Lab');
    const svg = await generateQrSvg(uri);
    assert.ok(svg.includes('<svg') && svg.includes('</svg>'));
  });

  it('validates vanity patterns and finds a short Bech32 vanity address via worker threads', async () => {
    assert.throws(() => validateVanityPattern('bio', 'p2wpkh'), /forbidden/);
    assert.throws(() => validateVanityPattern('0OIl', 'p2pkh'), /forbidden/);
    const res = await generateVanityAddress({
      pattern: 'q',
      addressType: 'p2wpkh',
      matchMode: 'prefix',
      network: 'mainnet',
      threads: 2,
      maxAttempts: 50000,
    });
    assert.equal(res.found, true);
    assert.ok(res.address.startsWith('bc1qq'));
    assert.equal(hexToBytes(res.privateKeyHex).length, 32);
  });
});
