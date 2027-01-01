import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  ELECTRUM_SEED_PREFIXES,
  electrumEncodeBigInt,
  electrumDecodeToBigInt,
  isElectrumNewSeed,
  detectElectrumSeedType,
  electrumMnemonicToSeed,
  generateElectrumSeed,
  generateElectrumWallet,
  buildFutureProofRecoveryKit,
  getFutureProofComparison,
  validateMnemonicDetailed,
  encryptWalletBackup,
  decryptWalletBackup,
  encryptBip38,
  decryptBip38,
} from '../src/index.js';

describe('Electrum v2+ Versioned Seeds, Future-Proofing & Isomorphic @noble Crypto', () => {
  it('matches official spesmilo/electrum test_mnemonic.py vectors (prefix & PBKDF2 seed)', () => {
    // Vector 1: English SegWit (100) without passphrase
    const w1 = 'wild father tree among universe such mobile favorite target dynamic credit identify';
    assert.equal(isElectrumNewSeed(w1, ELECTRUM_SEED_PREFIXES.segwit), true);
    const s1 = electrumMnemonicToSeed(w1, '');
    assert.equal(
      s1.seedHex,
      'aac2a6302e48577ab4b46f23dbae0774e2e62c796f797d0a1b5faeb528301e3064342dafb79069e7c4c6b8c38ae11d7a973bec0d4f70626f8cc5184a8d0b0756',
    );

    // Vector 2: English SegWit (100) with passphrase
    const s2 = electrumMnemonicToSeed(w1, 'Did you ever hear the tragedy of Darth Plagueis the Wise?');
    assert.equal(
      s2.seedHex,
      '4aa29f2aeb0127efb55138ab9e7be83b36750358751906f86c662b21a1ea1370f949e6d1a12fa56d3d93cadda93038c76ac8118597364e46f5156fde6183c82f',
    );

    // Official seed type detections from spesmilo/electrum test_mnemonic.py
    assert.equal(
      detectElectrumSeedType('cram swing cover prefer miss modify ritual silly deliver chunk behind inform able').seedType,
      'standard',
    );
    assert.equal(
      detectElectrumSeedType('frost pig brisk excite novel report camera enlist axis nation novel desert').seedType,
      'segwit',
    );
    assert.equal(
      detectElectrumSeedType('science dawn member doll dutch real can brick knife deny drive list').seedType,
      '2fa',
    );
    assert.equal(
      detectElectrumSeedType('agree install').seedType,
      '2fa_segwit',
    );

    // BIP-39-only phrase triggers Electrum deprecation explanation warning!
    const bip39 = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    const dBip39 = detectElectrumSeedType(bip39);
    assert.equal(dBip39.validElectrum, false);
    assert.equal(dBip39.seedType, 'bip39-only');
    assert.ok(dBip39.electrumWarning.includes('Electrum warns'));
  });

  it('generates genuine Electrum SegWit (100) and Standard (01) seeds (non-BIP-39 collision)', () => {
    for (const seedType of ['segwit', 'standard']) {
      const s = generateElectrumSeed({ seedType, words: 12 });
      assert.equal(s.seedType, seedType);
      assert.equal(s.seedPrefix, seedType === 'segwit' ? '100' : '01');
      assert.equal(s.wordCount, 12);
      assert.equal(s.alsoValidBip39Checksum, false);
      assert.equal(validateMnemonicDetailed(s.mnemonic, 'english').valid, false);
      assert.equal(detectElectrumSeedType(s.mnemonic).validElectrum, true);

      // Round-trip base-2048 encode <-> decode
      const n = electrumDecodeToBigInt(s.mnemonic);
      assert.equal(electrumEncodeBigInt(n), s.mnemonic);
    }
  });

  it('generates full Electrum v2+ wallets with zpub/xpub, m/0\' paths, and BIP-380 descriptors', () => {
    const sw = generateElectrumWallet({ seedType: 'segwit', words: 12, network: 'mainnet', addressCount: 3 });
    assert.equal(sw.seedPrefix, '100');
    assert.equal(sw.derivationPath, "m/0'");
    assert.ok(sw.accountSlip0132Pub.startsWith('zpub'));
    assert.ok(sw.receiveAddresses[0].address.startsWith('bc1q'));
    assert.equal(sw.receiveAddresses[0].path, "m/0'/0/0");
    assert.ok(sw.receiveDescriptor.includes('#'));

    // Restore produces identical wallet & addresses
    const restored = generateElectrumWallet({ mnemonic: sw.mnemonic, network: 'mainnet', addressCount: 3 });
    assert.equal(restored.receiveAddresses[0].address, sw.receiveAddresses[0].address);

    const std = generateElectrumWallet({ seedType: 'standard', words: 12, network: 'testnet', addressCount: 2 });
    assert.equal(std.seedPrefix, '01');
    assert.equal(std.derivationPath, 'm');
    assert.ok(std.accountSlip0132Pub.startsWith('tpub'));
    assert.ok(/^[mn]/.test(std.receiveAddresses[0].address));
  });

  it('builds Future-Proof Recovery Kit combining Electrum + BIP-39 + Output Descriptors', () => {
    const kit = buildFutureProofRecoveryKit({ network: 'mainnet', addressCount: 2 });
    assert.equal(kit.walletType, 'future-proof-recovery-kit');
    assert.equal(kit.electrum.seedPrefix, '100');
    assert.equal(kit.bip39.wordCount, 24);
    assert.ok(kit.descriptors.electrumReceive.includes('#'));
    assert.ok(kit.descriptors.bip86Receive.startsWith('tr('));
    assert.ok(getFutureProofComparison().standards.length === 4);
  });

  it('isomorphic @noble backup & BIP-38 match official vectors and round-trip cleanly', () => {
    const enc = encryptWalletBackup({ mnemonic: 'test-isomorphic' }, 'StrongPassphrase#2027!', { N: 16384 });
    const dec = decryptWalletBackup(enc.envelope, 'StrongPassphrase#2027!');
    assert.equal(dec.wallet.mnemonic, 'test-isomorphic');

    const b38 = decryptBip38('6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg', 'TestingOneTwoThree');
    assert.equal(b38.wif, '5KN7MzqK5wt2TP1fQCYyHBtDrXdJuXbUzm4A9rKAteGu3Qi5CVR');
    assert.equal(encryptBip38(b38.wif, 'TestingOneTwoThree').encrypted, '6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg');
  });
});
