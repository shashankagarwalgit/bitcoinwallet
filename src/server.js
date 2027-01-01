import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { listNetworks } from './networks.js';
import { listLanguages, generateMnemonicPhrase, validateMnemonicDetailed, mnemonicToSeedData } from './mnemonic.js';
import {
  generatePrivateKeyBytes,
  generateMiniPrivateKey,
  formatPrivateKeyDetails,
  formatPublicKeyDetails,
  inspectExtendedKey,
  convertExtendedKey,
} from './keys.js';
import {
  generateSingleKeyWallet,
  inspectAddress,
  deriveAllAddressesFromPubkey,
} from './addresses.js';
import {
  createRootNode,
  deriveAccount,
  derivePath,
  deriveWatchOnlyFromXpub,
  generateFullHDWallet,
} from './hd.js';
import {
  generateElectrumWallet,
  detectElectrumSeedType,
  buildFutureProofRecoveryKit,
  getFutureProofComparison,
} from './electrum.js';
import { deriveBip85Mnemonic, deriveBip85Wif, deriveBip85Xprv, deriveBip85Hex } from './bip85.js';
import { encryptBip38, decryptBip38 } from './bip38.js';
import { generateMultisigVault, deriveMultisigFromXpubs, createMultisigAddress } from './multisig.js';
import { splitSecret, reconstructSecret } from './shamir.js';
import { encryptWalletBackup, decryptWalletBackup, createWatchOnlyExport, addressesToCsv, generatePaperWalletHtml } from './backup.js';
import {
  signBitcoinMessage,
  verifyBitcoinMessage,
  signSchnorrMessage,
  verifySchnorrMessage,
  signEcdsaMessage,
  verifyEcdsaMessage,
} from './signing.js';
import { inspectPsbt, signPsbt, combinePsbts, finalizePsbt, estimateTransactionFee } from './psbt.js';
import { runAlgorithm, getAlgorithmOverview } from './algorithms.js';
import { buildBip21Uri, generateQrSvg, generateQrDataUrl } from './qr.js';
import { generateVanityAddress, validateVanityPattern } from './vanity.js';
import { assessPasswordStrength, estimateEntropy } from './security.js';
import { bytesToHex, utf8ToBytes } from './utils.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DOCS_DIR = path.resolve(__dirname, '../docs');
const PUBLIC_DIR = fs.existsSync(path.join(DOCS_DIR, 'index.html'))
  ? DOCS_DIR
  : path.resolve(__dirname, '../public');
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
};

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('Request body too large (max 2 MB)'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON payload'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  res.end(body);
}

function isAllowedHost(hostHeader) {
  if (!hostHeader) return false;
  const host = hostHeader.split(':')[0].toLowerCase();
  return host === '127.0.0.1' || host === 'localhost';
}

function verifyToken(expectedBuf, provided) {
  if (!provided || typeof provided !== 'string') return false;
  const provBuf = Buffer.from(provided, 'utf8');
  if (provBuf.length !== expectedBuf.length) return false;
  return timingSafeEqual(expectedBuf, provBuf);
}

function setSecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self';",
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

async function handleApi(pathname, body) {
  switch (pathname) {
    case '/api/meta':
      return {
        networks: listNetworks(),
        languages: listLanguages(),
        algorithms: getAlgorithmOverview(),
        futureProof: getFutureProofComparison(),
      };

    case '/api/electrum/generate':
      return generateElectrumWallet({
        seedType: body.seedType || 'segwit',
        words: Number(body.words || 12),
        mnemonic: body.mnemonic || undefined,
        passphrase: body.passphrase || '',
        network: body.network || 'mainnet',
        addressCount: Math.min(Math.max(Number(body.addressCount ?? 5), 1), 50),
        extraEntropy: body.extraEntropy || undefined,
      });

    case '/api/electrum/detect':
      return detectElectrumSeedType(body.mnemonic || '');

    case '/api/electrum/recovery-kit':
      return buildFutureProofRecoveryKit({
        network: body.network || 'mainnet',
        passphrase: body.passphrase || '',
        electrumSeedType: body.electrumSeedType || 'segwit',
        electrumWords: Number(body.electrumWords || 12),
        bip39Words: Number(body.bip39Words || 24),
        language: body.language || 'english',
        addressCount: Math.min(Math.max(Number(body.addressCount ?? 3), 1), 25),
      });

    case '/api/electrum/compare':
      return getFutureProofComparison();

    case '/api/wallet/hd':
      return generateFullHDWallet({
        words: body.words || 24,
        language: body.language || 'english',
        passphrase: body.passphrase || '',
        network: body.network || 'mainnet',
        mnemonic: body.mnemonic || undefined,
        extraEntropy: body.extraEntropy || undefined,
        physicalInput: body.physicalInput || undefined,
        physicalMode: body.physicalMode || 'dice',
        account: body.account ?? 0,
        addressCount: Math.min(Math.max(Number(body.addressCount ?? 5), 1), 50),
      });

    case '/api/wallet/hd/derive-path': {
      const rootInfo = createRootNode({
        mnemonic: body.mnemonic || undefined,
        passphrase: body.passphrase || '',
        seed: body.seed || undefined,
        network: body.network || 'mainnet',
      });
      return derivePath(rootInfo, body.path || "m/84'/0'/0'/0/0", body.addressType || 'p2wpkh');
    }

    case '/api/wallet/hd/account': {
      const rootInfo = createRootNode({
        mnemonic: body.mnemonic || undefined,
        passphrase: body.passphrase || '',
        seed: body.seed || undefined,
        network: body.network || 'mainnet',
      });
      return deriveAccount(rootInfo, {
        standard: body.standard || 'bip84',
        account: Number(body.account ?? 0),
        change: Number(body.change ?? 0),
        startIndex: Number(body.startIndex ?? 0),
        count: Math.min(Math.max(Number(body.count ?? 10), 1), 100),
      });
    }

    case '/api/wallet/single': {
      if (body.mode === 'mini') {
        const mini = generateMiniPrivateKey(Number(body.length || 30));
        const wallet = generateSingleKeyWallet(mini.privateKey, body.network || 'mainnet');
        return { miniKey: mini.miniKey, ...wallet };
      }
      if (body.privateKey) {
        return generateSingleKeyWallet(body.privateKey, body.network || 'mainnet', {
          format: body.format || 'auto',
        });
      }
      const priv = generatePrivateKeyBytes(body.extraEntropy || undefined);
      return generateSingleKeyWallet(priv, body.network || 'mainnet');
    }

    case '/api/mnemonic/generate':
      return generateMnemonicPhrase({
        words: body.words || 24,
        language: body.language || 'english',
        extraEntropy: body.extraEntropy || undefined,
        physicalInput: body.physicalInput || undefined,
        physicalMode: body.physicalMode || 'dice',
      });

    case '/api/mnemonic/validate': {
      const res = validateMnemonicDetailed(body.mnemonic, body.language || 'auto');
      if (res.valid && body.includeSeed) {
        const sd = mnemonicToSeedData(res.normalized, body.passphrase || '', res.language);
        res.seedHex = sd.seedHex;
        const rootInfo = createRootNode({ seed: sd.seed, network: body.network || 'mainnet' });
        res.masterFingerprint = rootInfo.masterFingerprint;
        res.rootXprv = rootInfo.xprv;
        res.rootXpub = rootInfo.xpub;
      }
      return res;
    }

    case '/api/entropy/estimate':
      return {
        entropy: estimateEntropy(body.input || ''),
        passwordStrength: assessPasswordStrength(body.input || ''),
      };

    case '/api/inspect/address':
      return inspectAddress(body.address);

    case '/api/inspect/pubkey': {
      const details = formatPublicKeyDetails(body.pubkey);
      const addresses = details.compressed
        ? deriveAllAddressesFromPubkey(details.compressed, body.network || 'mainnet')
        : { p2tr: deriveAllAddressesFromPubkey('02' + details.xOnly, body.network || 'mainnet').p2tr };
      return { ...details, addresses };
    }

    case '/api/inspect/privkey':
      return generateSingleKeyWallet(body.privateKey, body.network || 'mainnet', {
        format: body.format || 'auto',
      });

    case '/api/inspect/xkey':
      return inspectExtendedKey(body.xkey);

    case '/api/convert/xkey':
      return convertExtendedKey(body.xkey, body.targetPrefix);

    case '/api/watch-only':
      return deriveWatchOnlyFromXpub(body.xpub, {
        addressType: body.addressType || undefined,
        network: body.network || undefined,
        change: Number(body.change ?? 0),
        startIndex: Number(body.startIndex ?? 0),
        count: Math.min(Math.max(Number(body.count ?? 10), 1), 100),
      });

    case '/api/bip85': {
      const rootInfo = body.xprv
        ? { root: body.xprv }
        : createRootNode({ mnemonic: body.mnemonic, passphrase: body.passphrase || '', network: body.network || 'mainnet' });
      const key = body.xprv || rootInfo.xprv;
      const app = String(body.application || 'bip39').toLowerCase();
      if (app === 'bip39') {
        return deriveBip85Mnemonic(key, {
          words: body.words || 12,
          index: body.index ?? 0,
          language: body.language || 'english',
          network: body.network || 'mainnet',
        });
      }
      if (app === 'wif') return deriveBip85Wif(key, { index: body.index ?? 0, network: body.network || 'mainnet' });
      if (app === 'xprv') return deriveBip85Xprv(key, { index: body.index ?? 0, network: body.network || 'mainnet' });
      if (app === 'hex') return deriveBip85Hex(key, { bytes: body.bytes || 32, index: body.index ?? 0, network: body.network || 'mainnet' });
      throw new Error(`Unsupported BIP-85 application "${app}"`);
    }

    case '/api/multisig/generate':
      return generateMultisigVault({
        m: body.m || 2,
        n: body.n || 3,
        scriptType: body.scriptType || 'p2wsh',
        network: body.network || 'mainnet',
        words: body.words || 24,
        language: body.language || 'english',
        account: body.account ?? 0,
        addressCount: Math.min(Math.max(Number(body.addressCount ?? 5), 1), 25),
        sortKeys: body.sortKeys !== false,
      });

    case '/api/multisig/from-keys': {
      const items = (body.keys || []).map((s) => String(s).trim()).filter(Boolean);
      const isXpubs = items.length > 0 && /^(xpub|ypub|zpub|Ypub|Zpub|tpub|upub|vpub|Upub|Vpub)/.test(items[0]);
      if (isXpubs) {
        return deriveMultisigFromXpubs({
          m: body.m || 2,
          cosigners: items,
          scriptType: body.scriptType || 'p2wsh',
          network: body.network || 'mainnet',
          change: Number(body.change ?? 0),
          startIndex: Number(body.startIndex ?? 0),
          count: Math.min(Math.max(Number(body.count ?? 5), 1), 25),
          sortKeys: body.sortKeys !== false,
        });
      }
      return createMultisigAddress({
        m: body.m || 2,
        pubkeys: items,
        scriptType: body.scriptType || 'p2wsh',
        network: body.network || 'mainnet',
        sortKeys: body.sortKeys !== false,
      });
    }

    case '/api/backup/encrypt':
      return encryptWalletBackup(body.wallet, body.password, {
        label: body.label || '',
        N: body.N || 32768,
      });

    case '/api/backup/decrypt':
      return decryptWalletBackup(body.envelope, body.password);

    case '/api/backup/watch-only':
      return createWatchOnlyExport(body.wallet);

    case '/api/backup/csv':
      return { csv: addressesToCsv(body.addresses || [], Boolean(body.includeSecrets)) };

    case '/api/backup/paper-wallet': {
      const html = await generatePaperWalletHtml(body);
      return { html };
    }

    case '/api/bip38/encrypt':
      return encryptBip38(body.privateKey, body.passphrase, {
        compressed: body.compressed,
        network: body.network || 'mainnet',
      });

    case '/api/bip38/decrypt': {
      const res = decryptBip38(body.encrypted, body.passphrase, body.network || 'mainnet');
      return {
        privateKeyHex: res.privateKeyHex,
        wif: res.wif,
        compressed: res.compressed,
        address: res.address,
        network: res.network,
      };
    }

    case '/api/shamir/split':
      return splitSecret(body.secret, Number(body.threshold || 2), Number(body.totalShares || 3), {
        encoding: body.encoding || 'utf8',
      });

    case '/api/shamir/reconstruct': {
      const res = reconstructSecret(body.shares || [], { as: body.as || 'utf8' });
      return { ...res, secret: typeof res.secret === 'string' ? res.secret : bytesToHex(res.secret) };
    }

    case '/api/sign/bip137':
      return signBitcoinMessage(body.message, body.privateKey, {
        addressType: body.addressType || 'p2wpkh',
        network: body.network || 'mainnet',
      });

    case '/api/verify/bip137':
      return verifyBitcoinMessage(body.message, body.address, body.signature, body.network || undefined);

    case '/api/sign/schnorr':
      return signSchnorrMessage(body.message, body.privateKey, { isRawHash: Boolean(body.isRawHash) });

    case '/api/verify/schnorr':
      return verifySchnorrMessage(body.message, body.pubkey, body.signature, { isRawHash: Boolean(body.isRawHash) });

    case '/api/sign/ecdsa':
      return signEcdsaMessage(body.message, body.privateKey, { isRawHash: Boolean(body.isRawHash) });

    case '/api/verify/ecdsa':
      return verifyEcdsaMessage(body.message, body.pubkey, body.signature, { isRawHash: Boolean(body.isRawHash) });

    case '/api/psbt/inspect':
      return inspectPsbt(body.psbt, body.network || 'mainnet');

    case '/api/psbt/sign':
      return signPsbt(body.psbt, body.privateKey, {
        network: body.network || 'mainnet',
        finalize: Boolean(body.finalize),
      });

    case '/api/psbt/combine':
      return combinePsbts(body.psbts || [], body.network || 'mainnet');

    case '/api/psbt/finalize':
      return finalizePsbt(body.psbt, body.network || 'mainnet');

    case '/api/fee/estimate':
      return estimateTransactionFee(body);

    case '/api/algorithms/run':
      return runAlgorithm(body.algorithm, body.input || '', body.options || {});

    case '/api/qr': {
      const uri = body.isPaymentUri
        ? buildBip21Uri(body.text, { amount: body.amount, label: body.label, message: body.message })
        : String(body.text || '');
      const svg = await generateQrSvg(uri, { width: 240, margin: 1 });
      const dataUrl = await generateQrDataUrl(uri, { width: 280, margin: 1 });
      return { content: uri, svg, dataUrl };
    }

    case '/api/vanity/validate':
      return validateVanityPattern(body.pattern, body.addressType, body.matchMode, Boolean(body.caseSensitive));

    case '/api/vanity/generate':
      return generateVanityAddress({
        pattern: body.pattern,
        addressType: body.addressType || 'p2wpkh',
        matchMode: body.matchMode || 'prefix',
        network: body.network || 'mainnet',
        caseSensitive: Boolean(body.caseSensitive),
        maxAttempts: Math.min(Number(body.maxAttempts || 250000), 1000000),
      });

    default:
      return null;
  }
}

/**
 * Start the local-only offline Web UI HTTP server bound strictly to 127.0.0.1.
 * @param {{ port?: number, silent?: boolean }} [options]
 */
export function startServer(options = {}) {
  const host = '127.0.0.1';
  const port = Number(options.port ?? 3847);
  const sessionToken = randomBytes(24).toString('hex');
  const sessionTokenBuf = Buffer.from(sessionToken, 'utf8');

  const server = http.createServer(async (req, res) => {
    try {
      // Mitigate DNS rebinding attacks
      if (!isAllowedHost(req.headers.host)) {
        res.writeHead(403, { 'Content-Type': 'text/plain' });
        res.end('Forbidden: Localhost access only');
        return;
      }

      const urlObj = new URL(req.url || '/', `http://${host}:${port}`);
      const pathname = decodeURIComponent(urlObj.pathname);

      // API routes (POST with session token, GET /api/meta allowed with token)
      if (pathname.startsWith('/api/')) {
        if (!verifyToken(sessionTokenBuf, req.headers['x-session-token'])) {
          sendJson(res, 403, { error: 'Missing or invalid session token' });
          return;
        }
        if (req.method === 'GET' && pathname === '/api/meta') {
          sendJson(res, 200, await handleApi(pathname, {}));
          return;
        }
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'Method not allowed' });
          return;
        }
        const body = await readJsonBody(req);
        const result = await handleApi(pathname, body);
        if (result === null) {
          sendJson(res, 404, { error: `Unknown API route: ${pathname}` });
          return;
        }
        sendJson(res, 200, result);
        return;
      }

      // Static files from public/
      const safePath = pathname === '/' ? '/index.html' : pathname;
      const resolved = path.resolve(PUBLIC_DIR, '.' + safePath);
      if (!resolved.startsWith(PUBLIC_DIR)) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
      }
      if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }

      setSecurityHeaders(res);
      const ext = path.extname(resolved).toLowerCase();
      res.setHeader('Content-Type', MIME_TYPES[ext] || 'application/octet-stream');

      if (safePath === '/index.html') {
        const html = fs
          .readFileSync(resolved, 'utf8')
          .replace('__SESSION_TOKEN__', sessionToken)
          .replace('content="client-only-static"', `content="${sessionToken}"`);
        res.writeHead(200);
        res.end(html);
        return;
      }
      res.writeHead(200);
      fs.createReadStream(resolved).pipe(res);
    } catch (err) {
      // Never log request bodies or secrets to stdout/stderr
      sendJson(res, 400, { error: err?.message || 'Internal request error' });
    }
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      const url = `http://${host}:${actualPort}`;
      if (!options.silent) {
        console.log(`\nBTC Wallet Lab (Offline Local Server)`);
        console.log(`URL:      ${url}`);
        console.log(`Binding:  ${host} ONLY (no LAN exposure, zero external network calls)`);
        console.log(`Security: Strict CSP + per-session CSRF token + no-store + zero secret logging`);
        console.log(`Press Ctrl+C to stop.\n`);
      }
      resolve({ server, url, port: actualPort, sessionToken });
    });
  });
}

// Allow unused import lint cleanliness for formatPrivateKeyDetails / utf8ToBytes
void formatPrivateKeyDetails;
void utf8ToBytes;
