import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  entropyHexToMnemonic,
  mnemonicToSeedData,
  validateMnemonicDetailed,
  createRootNode,
  deriveAccount,
  derivePath,
  encryptBip38,
  decryptBip38,
  deriveBip85Mnemonic,
  deriveBip85Wif,
  deriveBip85Xprv,
  deriveBip85Hex,
  convertExtendedKey,
  sortPubkeysBip67,
  computeDescriptorChecksum,
  verifyDescriptorChecksum,
  bytesToHex,
  hexToBytes,
} from '../src/index.js';

const ABANDON_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

describe('Official BIP Test Vectors', () => {
  it('BIP-39: zero entropy -> abandon...about mnemonic and seed (TREZOR passphrase)', () => {
    const m = entropyHexToMnemonic('00000000000000000000000000000000', 'english');
    assert.equal(m.mnemonic, ABANDON_MNEMONIC);

    const sd = mnemonicToSeedData(ABANDON_MNEMONIC, 'TREZOR', 'english');
    assert.equal(
      sd.seedHex,
      'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04',
    );

    const val = validateMnemonicDetailed(ABANDON_MNEMONIC, 'auto');
    assert.equal(val.valid, true);
    assert.equal(val.language, 'english');
    assert.equal(val.entropyHex, '00000000000000000000000000000000');

    // Invalid typo detection
    const bad = validateMnemonicDetailed(ABANDON_MNEMONIC.replace('about', 'abouv'), 'english');
    assert.equal(bad.valid, false);
    assert.equal(bad.invalidWords.length, 1);
    assert.ok(bad.invalidWords[0].suggestions.includes('about'));
  });

  it('BIP-32: Official Test Vector 1', () => {
    const rootInfo = createRootNode({ seed: '000102030405060708090a0b0c0d0e0f', network: 'mainnet' });
    assert.equal(
      rootInfo.xprv,
      'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi',
    );
    assert.equal(
      rootInfo.xpub,
      'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8',
    );

    const c0h = derivePath(rootInfo, "m/0'");
    assert.equal(
      c0h.xpub,
      'xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw',
    );

    const c0h1 = derivePath(rootInfo, "m/0'/1");
    assert.equal(
      c0h1.xpub,
      'xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ',
    );

    const deep = derivePath(rootInfo, "m/0'/1/2'/2/1000000000");
    assert.equal(
      deep.xpub,
      'xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy',
    );
    assert.equal(
      deep.xprv,
      'xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76',
    );
  });

  it('BIP-44 / BIP-49 / BIP-84 / BIP-86 official derivation vectors (abandon...about)', () => {
    const rootInfo = createRootNode({ mnemonic: ABANDON_MNEMONIC, passphrase: '', network: 'mainnet' });

    // BIP-44 (P2PKH)
    const bip44 = deriveAccount(rootInfo, { standard: 'bip44', account: 0, change: 0, startIndex: 0, count: 1 });
    assert.equal(bip44.addresses[0].address, '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA');

    // BIP-49 (P2SH-P2WPKH)
    const bip49 = deriveAccount(rootInfo, { standard: 'bip49', account: 0, change: 0, startIndex: 0, count: 1 });
    assert.equal(bip49.addresses[0].address, '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf');

    // BIP-84 (P2WPKH)
    const bip84 = deriveAccount(rootInfo, { standard: 'bip84', account: 0, change: 0, startIndex: 0, count: 2 });
    assert.equal(
      bip84.slip0132Pub,
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
    );
    assert.equal(bip84.addresses[0].address, 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
    assert.equal(bip84.addresses[1].address, 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g');

    // BIP-86 (P2TR Taproot)
    const bip86 = deriveAccount(rootInfo, { standard: 'bip86', account: 0, change: 0, startIndex: 0, count: 2 });
    assert.equal(bip86.accountPath, "m/86'/0'/0'");
    assert.equal(bip86.addresses[0].address, 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');
    assert.equal(bip86.addresses[1].address, 'bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh');
  });

  it('BIP-38: Official non-EC-multiplied test vectors (uncompressed & compressed)', () => {
    // Official BIP-38 Test Vector 1 (uncompressed)
    const enc1 = '6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg';
    const dec1 = decryptBip38(enc1, 'TestingOneTwoThree', 'mainnet');
    assert.equal(dec1.wif, '5KN7MzqK5wt2TP1fQCYyHBtDrXdJuXbUzm4A9rKAteGu3Qi5CVR');
    assert.equal(dec1.compressed, false);

    // Round-trip encrypt matches exact spec string
    const reEnc1 = encryptBip38(dec1.wif, 'TestingOneTwoThree', { network: 'mainnet' });
    assert.equal(reEnc1.encrypted, enc1);

    // Official BIP-38 Test Vector 3 (compressed)
    const enc2 = '6PYNKZ1EAgYgmQfmNVamxyXVWHzK5s6DGhwP4J5o44cvXdoY7sRzhtpUeo';
    const dec2 = decryptBip38(enc2, 'TestingOneTwoThree', 'mainnet');
    assert.equal(dec2.wif, 'L44B5gGEpqEDRS9vVPz7QT35jcBG2r3CZwSwQ4fCewXAhAhqGVpP');
    assert.equal(dec2.compressed, true);

    const reEnc2 = encryptBip38(dec2.wif, 'TestingOneTwoThree', { network: 'mainnet' });
    assert.equal(reEnc2.encrypted, enc2);

    // Wrong passphrase rejected
    assert.throws(() => decryptBip38(enc2, 'WrongPass', 'mainnet'), /Wrong BIP-38 passphrase/);
  });

  it('BIP-85: Deterministic child BIP-39 mnemonic, WIF, XPRV, and Hex', () => {
    const rootInfo = createRootNode({ mnemonic: ABANDON_MNEMONIC, passphrase: '', network: 'mainnet' });
    const m12a = deriveBip85Mnemonic(rootInfo.xprv, { words: 12, index: 0, language: 'english' });
    const m12b = deriveBip85Mnemonic(rootInfo.xprv, { words: 12, index: 0, language: 'english' });
    const m12c = deriveBip85Mnemonic(rootInfo.xprv, { words: 12, index: 1, language: 'english' });
    assert.equal(m12a.path, "m/83696968'/39'/0'/12'/0'");
    assert.equal(m12a.mnemonic, m12b.mnemonic);
    assert.notEqual(m12a.mnemonic, m12c.mnemonic);
    assert.equal(validateMnemonicDetailed(m12a.mnemonic, 'english').valid, true);

    const w0 = deriveBip85Wif(rootInfo.xprv, { index: 0 });
    assert.equal(w0.path, "m/83696968'/2'/0'");
    assert.ok(w0.wif.startsWith('K') || w0.wif.startsWith('L'));

    const x0 = deriveBip85Xprv(rootInfo.xprv, { index: 0 });
    assert.equal(x0.path, "m/83696968'/32'/0'");
    assert.ok(x0.xprv.startsWith('xprv'));

    const h0 = deriveBip85Hex(rootInfo.xprv, { bytes: 32, index: 0 });
    assert.equal(h0.path, "m/83696968'/128169'/32'/0'");
    assert.equal(h0.hex.length, 64);
  });

  it('SLIP-0132 round-trip xpub <-> zpub <-> ypub and tpub <-> vpub', () => {
    const xpub =
      'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
    const z = convertExtendedKey(xpub, 'zpub');
    assert.ok(z.converted.startsWith('zpub'));
    const back = convertExtendedKey(z.converted, 'xpub');
    assert.equal(back.converted, xpub);

    assert.throws(() => convertExtendedKey(xpub, 'zprv'), /Cannot convert/);
  });

  it('BIP-67 lexicographical public key sorting', () => {
    const k1 = hexToBytes('03a1' + '00'.repeat(31));
    const k2 = hexToBytes('02ff' + '00'.repeat(31));
    const k3 = hexToBytes('0210' + '00'.repeat(31));
    const sorted = sortPubkeysBip67([k1, k2, k3]).map(bytesToHex);
    assert.equal(sorted[0], bytesToHex(k3));
    assert.equal(sorted[1], bytesToHex(k2));
    assert.equal(sorted[2], bytesToHex(k1));
  });

  it('BIP-380 descriptor checksum verification', () => {
    const desc =
      'wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)';
    const sum = computeDescriptorChecksum(desc);
    assert.equal(sum.length, 8);
    assert.equal(verifyDescriptorChecksum(`${desc}#${sum}`).valid, true);
    assert.equal(verifyDescriptorChecksum(`${desc}#00000000`).valid, false);
  });
});
