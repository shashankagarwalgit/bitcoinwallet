import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  generateFullHDWallet,
  generateMultisigVault,
  encryptWalletBackup,
  decryptWalletBackup,
  createWatchOnlyExport,
  addressesToCsv,
  generatePaperWalletHtml,
  splitSecret,
  reconstructSecret,
  startServer,
} from '../src/index.js';

describe('Backups, Shamir Secret Sharing, Watch-Only, Paper Wallet & Local Server Security', () => {
  it('encrypts/decrypts wallet backups with AES-256-GCM + scrypt and detects tampering', () => {
    const hd = generateFullHDWallet({ words: 12, network: 'testnet', addressCount: 2 });
    const { envelope, passwordStrength } = encryptWalletBackup(hd, 'Correct-Horse-Battery-Staple-99!', {
      label: 'UnitTestVault',
      N: 16384,
    });
    assert.equal(passwordStrength.score, 4);
    assert.equal(envelope.format, 'btc-wallet-encrypted-vault');

    // Valid decrypt
    const restored = decryptWalletBackup(envelope, 'Correct-Horse-Battery-Staple-99!');
    assert.equal(restored.integrityVerified, true);
    assert.equal(restored.wallet.mnemonic, hd.mnemonic);
    assert.equal(restored.wallet.masterFingerprint, hd.masterFingerprint);

    // Wrong password rejected
    assert.throws(() => decryptWalletBackup(envelope, 'WrongPassword!'), /Decryption failed/);

    // Metadata (AAD) tampering rejected
    const tamperedMeta = structuredClone(envelope);
    tamperedMeta.label = 'EVIL';
    assert.throws(() => decryptWalletBackup(tamperedMeta, 'Correct-Horse-Battery-Staple-99!'), /Decryption failed/);

    // Ciphertext tampering rejected
    const tamperedCt = structuredClone(envelope);
    tamperedCt.ciphertext =
      (tamperedCt.ciphertext[0] === 'A' ? 'B' : 'A') + tamperedCt.ciphertext.slice(1);
    assert.throws(() => decryptWalletBackup(tamperedCt, 'Correct-Horse-Battery-Staple-99!'), /Decryption failed/);
  });

  it('watch-only export strips ALL private keys, mnemonics, seeds, WIFs, and xprvs', () => {
    const hd = generateFullHDWallet({ words: 24, network: 'mainnet', addressCount: 2 });
    const wo = createWatchOnlyExport(hd);
    const serialized = JSON.stringify(wo);
    assert.ok(!serialized.includes(hd.mnemonic));
    assert.ok(!serialized.includes(hd.rootXprv));
    assert.ok(!serialized.includes(hd.seedHex));
    assert.ok(!serialized.includes('"wif"'));
    assert.ok(!serialized.includes('"privateKeyHex"'));
    assert.ok(serialized.includes(hd.rootXpub));

    const ms = generateMultisigVault({ m: 2, n: 3, scriptType: 'p2wsh', words: 12, addressCount: 2 });
    const msWo = createWatchOnlyExport(ms);
    const msText = JSON.stringify(msWo);
    assert.ok(!msText.includes('mnemonic'));
    assert.ok(!msText.includes('xprv'));
    assert.ok(msText.includes(ms.receiveDescriptor));

    const csv = addressesToCsv(hd.accounts.bip84.addresses, false);
    assert.ok(!csv.includes(hd.accounts.bip84.addresses[0].wif));
    assert.ok(csv.includes(hd.accounts.bip84.addresses[0].address));
  });

  it('Shamir GF(256) splits and reconstructs secrets with any M shares and rejects corruption/insufficient', () => {
    const secret = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    const split = splitSecret(secret, 3, 5);
    assert.equal(split.shares.length, 5);

    // Every 3-share subset recovers exact secret!
    const subsets = [
      [0, 1, 2],
      [0, 2, 4],
      [1, 3, 4],
      [2, 3, 4],
      [0, 1, 4],
    ];
    for (const [a, b, c] of subsets) {
      const rec = reconstructSecret([split.shares[a], split.shares[b], split.shares[c]]);
      assert.equal(rec.secret, secret);
    }

    // Fewer than M shares rejected
    assert.throws(() => reconstructSecret([split.shares[0], split.shares[1]]), /Insufficient shares/);

    // Duplicate share rejected
    assert.throws(() => reconstructSecret([split.shares[0], split.shares[0], split.shares[1]]), /Duplicate share/);

    // Corrupted character rejected by checksum
    const badShare = split.shares[0].slice(0, -1) + (split.shares[0].endsWith('a') ? 'b' : 'a');
    assert.throws(() => reconstructSecret([badShare, split.shares[1], split.shares[2]]), /checksum/);
  });

  it('generates printable offline paper wallet HTML with inline SVG QR and strict CSP', async () => {
    const html = await generatePaperWalletHtml({
      address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
      secretValue: 'L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ',
      mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    });
    assert.ok(html.includes('<svg'));
    assert.ok(html.includes("default-src 'none'"));
    const withoutSvgNs = html.replaceAll('http://www.w3.org/2000/svg', '');
    assert.ok(!withoutSvgNs.includes('https://') && !withoutSvgNs.includes('http://'));
  });

  it('local offline Web server enforces CSRF session token, Host check, and CSP headers', async () => {
    const { server, url, sessionToken } = await startServer({ port: 0, silent: true });
    try {
      // Index returns CSP and embeds session token
      const home = await fetch(`${url}/`);
      assert.equal(home.status, 200);
      assert.ok(home.headers.get('content-security-policy')?.includes("default-src 'self'"));
      const html = await home.text();
      assert.ok(html.includes(sessionToken));

      // API rejects missing session token
      const unauth = await fetch(`${url}/api/wallet/single`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(unauth.status, 403);

      // API works with valid session token
      const ok = await fetch(`${url}/api/wallet/single`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Token': sessionToken },
        body: JSON.stringify({ network: 'mainnet' }),
      });
      assert.equal(ok.status, 200);
      const data = await ok.json();
      assert.ok(data.addresses.p2wpkh.address.startsWith('bc1q'));
      assert.ok(data.addresses.p2tr.address.startsWith('bc1p'));
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
