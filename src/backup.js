import { createCipheriv, createDecipheriv, scryptSync, randomBytes } from 'node:crypto';
import { sha256 } from './algorithms.js';
import { assessPasswordStrength, constantTimeEqual, wipeBytes, writeSecretFile } from './security.js';
import { generateQrSvg } from './qr.js';
import {
  bytesToBase64,
  base64ToBytes,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
  bytesToUtf8,
  escapeHtml,
} from './utils.js';

const BACKUP_FORMAT = 'btc-wallet-encrypted-vault';
const BACKUP_VERSION = 1;

/**
 * Encrypt any wallet JSON object (HD wallet, single-key wallet, multisig vault)
 * into an authenticated AES-256-GCM + scrypt encrypted backup JSON envelope.
 *
 * @param {object} walletPayload
 * @param {string} password
 * @param {object} [options]
 * @param {number} [options.N=32768] scrypt cost (power of 2; 16384 or 32768 or 65536)
 * @param {number} [options.r=8]
 * @param {number} [options.p=1]
 * @param {string} [options.label]
 */
export function encryptWalletBackup(walletPayload, password, options = {}) {
  if (!password || typeof password !== 'string') {
    throw new Error('Encryption password is required');
  }
  const N = Number(options.N || 32768);
  const r = Number(options.r || 8);
  const p = Number(options.p || 1);

  const plaintext = utf8ToBytes(JSON.stringify(walletPayload));
  const plaintextSha256 = bytesToHex(sha256(plaintext));
  const salt = new Uint8Array(randomBytes(32));
  const iv = new Uint8Array(randomBytes(12)); // 96-bit recommended nonce for GCM
  const maxmem = Math.max(128 * 1024 * 1024, 256 * N * r);

  const key = new Uint8Array(scryptSync(utf8ToBytes(password), salt, 32, { N, r, p, maxmem }));

  const meta = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    createdAt: new Date().toISOString(),
    network: walletPayload.network || 'unknown',
    walletType: walletPayload.walletType || 'generic',
    label: options.label || '',
  };
  const aad = utf8ToBytes(JSON.stringify(meta));

  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ct1 = new Uint8Array(cipher.update(plaintext));
  const ct2 = new Uint8Array(cipher.final());
  const ciphertext = new Uint8Array(ct1.length + ct2.length);
  ciphertext.set(ct1, 0);
  ciphertext.set(ct2, ct1.length);
  const authTag = new Uint8Array(cipher.getAuthTag());

  wipeBytes(key, plaintext);

  return {
    envelope: {
      ...meta,
      kdf: { algorithm: 'scrypt', N, r, p, keyLen: 32, salt: bytesToBase64(salt) },
      cipher: { algorithm: 'aes-256-gcm', iv: bytesToBase64(iv), authTag: bytesToBase64(authTag) },
      integrity: { plaintextSha256 },
      ciphertext: bytesToBase64(ciphertext),
    },
    passwordStrength: assessPasswordStrength(password),
  };
}

/**
 * Decrypt and verify an AES-256-GCM + scrypt encrypted wallet backup envelope.
 * Rejects wrong passwords and any modification to metadata, ciphertext, IV, or auth tag.
 *
 * @param {object | string} envelopeInput Parsed object or JSON string
 * @param {string} password
 */
export function decryptWalletBackup(envelopeInput, password) {
  if (!password || typeof password !== 'string') {
    throw new Error('Decryption password is required');
  }
  const env = typeof envelopeInput === 'string' ? JSON.parse(envelopeInput) : envelopeInput;
  if (!env || env.format !== BACKUP_FORMAT || env.version !== BACKUP_VERSION) {
    throw new Error('Unrecognized or unsupported encrypted backup format');
  }
  if (env.kdf?.algorithm !== 'scrypt' || env.cipher?.algorithm !== 'aes-256-gcm') {
    throw new Error('Unsupported KDF or cipher algorithm in backup envelope');
  }

  const { N, r, p, keyLen, salt: saltB64 } = env.kdf;
  const salt = base64ToBytes(saltB64);
  const iv = base64ToBytes(env.cipher.iv);
  const authTag = base64ToBytes(env.cipher.authTag);
  const ciphertext = base64ToBytes(env.ciphertext);
  const maxmem = Math.max(128 * 1024 * 1024, 256 * N * r);

  const key = new Uint8Array(scryptSync(utf8ToBytes(password), salt, keyLen || 32, { N, r, p, maxmem }));

  const meta = {
    format: env.format,
    version: env.version,
    createdAt: env.createdAt,
    network: env.network,
    walletType: env.walletType,
    label: env.label || '',
  };
  const aad = utf8ToBytes(JSON.stringify(meta));

  let plaintext;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const p1 = new Uint8Array(decipher.update(ciphertext));
    const p2 = new Uint8Array(decipher.final());
    plaintext = new Uint8Array(p1.length + p2.length);
    plaintext.set(p1, 0);
    plaintext.set(p2, p1.length);
  } catch {
    wipeBytes(key);
    throw new Error('Decryption failed: wrong password or tampered backup file.');
  }
  wipeBytes(key);

  if (env.integrity?.plaintextSha256) {
    const actualHash = sha256(plaintext);
    const expectedHash = hexToBytes(env.integrity.plaintextSha256);
    if (!constantTimeEqual(actualHash, expectedHash)) {
      wipeBytes(plaintext);
      throw new Error('Integrity check failed: plaintext SHA-256 mismatch.');
    }
  }

  const wallet = JSON.parse(bytesToUtf8(plaintext));
  wipeBytes(plaintext);
  return {
    meta,
    wallet,
    integrityVerified: true,
  };
}

/**
 * Strip all private keys, seeds, mnemonics, WIFs, and xprvs to create a safe watch-only export.
 * @param {object} wallet
 */
export function createWatchOnlyExport(wallet) {
  if (!wallet || typeof wallet !== 'object') {
    throw new Error('Invalid wallet object');
  }

  if (wallet.walletType === 'multisig-vault') {
    return {
      walletType: 'multisig-watch-only',
      exportedAt: new Date().toISOString(),
      network: wallet.network,
      quorum: wallet.quorum,
      m: wallet.m,
      n: wallet.n,
      scriptType: wallet.scriptType,
      bip67Sorted: wallet.bip67Sorted,
      derivationPath: wallet.derivationPath,
      receiveDescriptor: wallet.receiveDescriptor,
      changeDescriptor: wallet.changeDescriptor,
      bsms: wallet.bsms,
      coldcardTextConfig: wallet.coldcardTextConfig,
      cosigners: (wallet.cosigners || []).map((c) => ({
        id: c.id,
        label: c.label,
        masterFingerprint: c.masterFingerprint,
        derivationPath: c.derivationPath,
        xpub: c.xpub,
        slip0132Prefix: c.slip0132Prefix,
        slip0132Xpub: c.slip0132Xpub,
      })),
      addresses: (wallet.addresses || []).map((a) => ({
        index: a.index,
        change: a.change,
        relativePath: a.relativePath,
        address: a.address,
        scriptPubKeyHex: a.scriptPubKeyHex,
      })),
    };
  }

  if (wallet.walletType === 'hd-bip32-bip39') {
    const accounts = {};
    for (const [std, acct] of Object.entries(wallet.accounts || {})) {
      accounts[std] = {
        standard: acct.standard,
        addressType: acct.addressType,
        account: acct.account,
        accountPath: acct.accountPath,
        bip32Xpub: acct.bip32Xpub,
        slip0132Pub: acct.slip0132Pub,
        slip0132PubPrefix: acct.slip0132PubPrefix,
        receiveDescriptor: acct.receiveDescriptor,
        changeDescriptor: acct.changeDescriptor,
        addresses: (acct.addresses || []).map((a) => ({
          index: a.index,
          change: a.change,
          path: a.path,
          address: a.address,
          publicKeyHex: a.publicKeyHex,
          scriptPubKeyHex: a.scriptPubKeyHex,
          descriptor: a.descriptor,
        })),
      };
    }
    return {
      walletType: 'hd-watch-only',
      exportedAt: new Date().toISOString(),
      network: wallet.network,
      masterFingerprint: wallet.masterFingerprint,
      rootXpub: wallet.rootXpub,
      accounts,
    };
  }

  // Generic single-key wallet
  return {
    walletType: 'single-watch-only',
    exportedAt: new Date().toISOString(),
    network: wallet.network,
    publicKey: wallet.publicKey,
    addresses: wallet.addresses,
  };
}

/**
 * Convert an array of derived addresses into CSV text.
 * @param {object[]} addresses
 * @param {boolean} [includeSecrets=false]
 */
export function addressesToCsv(addresses, includeSecrets = false) {
  const headers = includeSecrets
    ? ['index', 'path', 'address', 'publicKeyHex', 'wif', 'privateKeyHex']
    : ['index', 'path', 'address', 'publicKeyHex'];
  const csvEscape = (v) => {
    const s = String(v ?? '');
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [headers.join(',')];
  for (const a of addresses) {
    lines.push(
      headers
        .map((h) => csvEscape(h === 'path' ? (a.path || a.relativePath || '') : a[h]))
        .join(','),
    );
  }
  return lines.join('\n') + '\n';
}

/**
 * Generate a self-contained printable offline HTML paper wallet with inline SVG QR codes.
 * Zero external requests, fonts, or scripts — safe to print on an air-gapped machine.
 *
 * @param {object} data
 * @param {string} data.address
 * @param {string} [data.title='Bitcoin Cold Storage Paper Wallet']
 * @param {string} [data.network='mainnet']
 * @param {string} [data.addressType='P2WPKH']
 * @param {string} [data.publicKey]
 * @param {string} [data.derivationPath]
 * @param {string} [data.secretLabel='Private Key (WIF)']
 * @param {string} [data.secretValue]
 * @param {string} [data.mnemonic]
 * @param {string} [data.descriptor]
 */
export async function generatePaperWalletHtml(data) {
  const addrSvg = await generateQrSvg(data.address, { margin: 1, width: 220 });
  const secretSvg = data.secretValue
    ? await generateQrSvg(data.secretValue, { margin: 1, width: 220 })
    : '';
  const words = data.mnemonic ? data.mnemonic.trim().split(/\s+/) : [];
  const wordGrid = words.length
    ? `<div class="mnemonic-section">
        <h3>BIP-39 Recovery Seed Phrase (${words.length} words)</h3>
        <div class="word-grid">
          ${words.map((w, i) => `<div class="word-cell"><span class="word-idx">${i + 1}</span><span class="word-txt">${escapeHtml(w)}</span></div>`).join('')}
        </div>
      </div>`
    : '';

  const secretBlock = data.secretValue
    ? `<div class="panel secret-panel">
        <div class="badge danger">DO NOT SHARE — SPEND KEY</div>
        <h3>${escapeHtml(data.secretLabel || 'Private Key (WIF)')}</h3>
        <div class="qr-box">${secretSvg}</div>
        <code class="mono break">${escapeHtml(data.secretValue)}</code>
      </div>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>${escapeHtml(data.title || 'Bitcoin Paper Wallet')}</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; padding: 24px; background: #f3f4f6; color: #111827; }
  .sheet { max-width: 920px; margin: 0 auto; background: #fff; border: 2px dashed #9ca3af; border-radius: 12px; padding: 24px; }
  header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #f7931a; padding-bottom: 12px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 20px; color: #111827; }
  .meta { font-size: 12px; color: #4b5563; text-align: right; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
  .panel { border: 1px solid #d1d5db; border-radius: 10px; padding: 16px; text-align: center; }
  .secret-panel { border: 2px solid #b91c1c; background: #fef2f2; }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; background: #dcfce7; color: #166534; margin-bottom: 8px; }
  .badge.danger { background: #fee2e2; color: #991b1b; }
  h3 { margin: 4px 0 12px; font-size: 14px; text-transform: uppercase; letter-spacing: 0.03em; }
  .qr-box { display: flex; justify-content: center; margin: 8px 0 12px; }
  .qr-box svg { background: #fff; border: 1px solid #e5e7eb; padding: 6px; border-radius: 6px; }
  code.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; display: block; padding: 8px; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; }
  .break { word-break: break-all; }
  .mnemonic-section { margin-top: 20px; border: 2px solid #b45309; background: #fffbeb; border-radius: 10px; padding: 16px; }
  .word-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-top: 10px; }
  .word-cell { border: 1px solid #fcd34d; background: #fff; border-radius: 6px; padding: 6px 8px; display: flex; gap: 8px; align-items: center; }
  .word-idx { font-size: 11px; color: #92400e; font-weight: 700; min-width: 18px; }
  .word-txt { font-family: ui-monospace, Consolas, monospace; font-size: 13px; font-weight: 600; }
  .details { margin-top: 16px; font-size: 12px; color: #374151; border-top: 1px solid #e5e7eb; padding-top: 12px; }
  .warn { margin-top: 16px; font-size: 11px; color: #6b7280; background: #f9fafb; padding: 10px; border-radius: 6px; }
  @media print {
    body { background: #fff; padding: 0; }
    .sheet { border: 1px dashed #6b7280; }
    .no-print { display: none; }
  }
</style>
</head>
<body>
<div class="sheet">
  <header>
    <div>
      <h1>&#8383; ${escapeHtml(data.title || 'Bitcoin Cold Storage Paper Wallet')}</h1>
      <div style="font-size:12px;color:#6b7280;">Offline Generated &bull; Zero External Assets &bull; Fold &amp; Seal Before Storage</div>
    </div>
    <div class="meta">
      <div><strong>Network:</strong> ${escapeHtml((data.network || 'mainnet').toUpperCase())}</div>
      <div><strong>Type:</strong> ${escapeHtml(data.addressType || 'P2WPKH')}</div>
      <div><strong>Created:</strong> ${escapeHtml(new Date().toISOString().slice(0, 19) + 'Z')}</div>
    </div>
  </header>

  <div class="grid">
    <div class="panel">
      <div class="badge">SHARE TO RECEIVE FUNDS</div>
      <h3>Public Deposit Address</h3>
      <div class="qr-box">${addrSvg}</div>
      <code class="mono break">${escapeHtml(data.address)}</code>
    </div>
    ${secretBlock}
  </div>

  ${wordGrid}

  <div class="details">
    ${data.derivationPath ? `<div><strong>Derivation Path:</strong> <code>${escapeHtml(data.derivationPath)}</code></div>` : ''}
    ${data.publicKey ? `<div style="margin-top:4px;"><strong>Public Key:</strong> <code class="break">${escapeHtml(data.publicKey)}</code></div>` : ''}
    ${data.descriptor ? `<div style="margin-top:4px;"><strong>Output Descriptor:</strong> <code class="break">${escapeHtml(data.descriptor)}</code></div>` : ''}
  </div>

  <div class="warn">
    <strong>Security Notice:</strong> Anyone who sees the private key or seed phrase above can spend ALL funds permanently.
    Store multiple physical copies in fire/water-resistant locations, never photograph or upload them to cloud storage,
    and verify recovery on a test amount before sending significant value.
  </div>
  <div class="no-print" style="margin-top:14px;text-align:right;">
    <button onclick="window.print()" style="padding:8px 16px;font-weight:600;cursor:pointer;">Print Paper Wallet</button>
  </div>
</div>
</body>
</html>`;
}

export { writeSecretFile };
