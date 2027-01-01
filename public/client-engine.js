/**
 * Pure client-side execution engine that routes all Web UI actions directly to src/browser.js.
 * Works identically on GitHub Pages (static hosting), offline local files, and localhost server!
 * ZERO network requests — private keys and seeds NEVER leave the user's browser memory.
 */

import * as btc from '../src/browser.js';

export async function dispatchLocal(route, body = {}) {
  switch (route) {
    case '/api/meta':
      return {
        networks: btc.listNetworks(),
        languages: btc.listLanguages(),
        algorithms: btc.getAlgorithmOverview(),
        futureProof: btc.getFutureProofComparison(),
      };

    case '/api/electrum/generate':
      return btc.generateElectrumWallet({
        seedType: body.seedType || 'segwit',
        words: Number(body.words || 12),
        mnemonic: body.mnemonic || undefined,
        passphrase: body.passphrase || '',
        network: body.network || 'mainnet',
        addressCount: Math.min(Math.max(Number(body.addressCount ?? 5), 1), 50),
        extraEntropy: body.extraEntropy || undefined,
      });

    case '/api/electrum/detect':
      return btc.detectElectrumSeedType(body.mnemonic || '');

    case '/api/electrum/recovery-kit':
      return btc.buildFutureProofRecoveryKit({
        network: body.network || 'mainnet',
        passphrase: body.passphrase || '',
        electrumSeedType: body.electrumSeedType || 'segwit',
        electrumWords: Number(body.electrumWords || 12),
        bip39Words: Number(body.bip39Words || 24),
        language: body.language || 'english',
        addressCount: Math.min(Math.max(Number(body.addressCount ?? 3), 1), 25),
      });

    case '/api/electrum/compare':
      return btc.getFutureProofComparison();

    case '/api/wallet/hd':
      return btc.generateFullHDWallet({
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
      const rootInfo = btc.createRootNode({
        mnemonic: body.mnemonic || undefined,
        passphrase: body.passphrase || '',
        seed: body.seed || undefined,
        network: body.network || 'mainnet',
      });
      return btc.derivePath(rootInfo, body.path || "m/84'/0'/0'/0/0", body.addressType || 'p2wpkh');
    }

    case '/api/wallet/single': {
      if (body.mode === 'mini') {
        const mini = btc.generateMiniPrivateKey(Number(body.length || 30));
        const wallet = btc.generateSingleKeyWallet(mini.privateKey, body.network || 'mainnet');
        return { miniKey: mini.miniKey, ...wallet };
      }
      if (body.privateKey) {
        return btc.generateSingleKeyWallet(body.privateKey, body.network || 'mainnet', {
          format: body.format || 'auto',
        });
      }
      const priv = btc.generatePrivateKeyBytes(body.extraEntropy || undefined);
      return btc.generateSingleKeyWallet(priv, body.network || 'mainnet');
    }

    case '/api/mnemonic/validate': {
      const res = btc.validateMnemonicDetailed(body.mnemonic, body.language || 'auto');
      if (res.valid && body.includeSeed) {
        const sd = btc.mnemonicToSeedData(res.normalized, body.passphrase || '', res.language);
        res.seedHex = sd.seedHex;
        const rootInfo = btc.createRootNode({ seed: sd.seed, network: body.network || 'mainnet' });
        res.masterFingerprint = rootInfo.masterFingerprint;
        res.rootXprv = rootInfo.xprv;
        res.rootXpub = rootInfo.xpub;
      }
      res.electrumCheck = btc.detectElectrumSeedType(res.normalized || body.mnemonic || '');
      return res;
    }

    case '/api/inspect/address':
      return btc.inspectAddress(body.address);

    case '/api/inspect/pubkey': {
      const details = btc.formatPublicKeyDetails(body.pubkey);
      const addresses = details.compressed
        ? btc.deriveAllAddressesFromPubkey(details.compressed, body.network || 'mainnet')
        : { p2tr: btc.deriveAllAddressesFromPubkey('02' + details.xOnly, body.network || 'mainnet').p2tr };
      return { ...details, addresses };
    }

    case '/api/inspect/privkey':
      return btc.generateSingleKeyWallet(body.privateKey, body.network || 'mainnet', {
        format: body.format || 'auto',
      });

    case '/api/inspect/xkey':
      return btc.inspectExtendedKey(body.xkey);

    case '/api/convert/xkey':
      return btc.convertExtendedKey(body.xkey, body.targetPrefix);

    case '/api/watch-only':
      return btc.deriveWatchOnlyFromXpub(body.xpub, {
        addressType: body.addressType || undefined,
        network: body.network || undefined,
        change: Number(body.change ?? 0),
        startIndex: Number(body.startIndex ?? 0),
        count: Math.min(Math.max(Number(body.count ?? 10), 1), 100),
      });

    case '/api/bip85': {
      const key = body.xprv
        || btc.createRootNode({ mnemonic: body.mnemonic, passphrase: body.passphrase || '', network: body.network || 'mainnet' }).xprv;
      const app = String(body.application || 'bip39').toLowerCase();
      if (app === 'bip39') {
        return btc.deriveBip85Mnemonic(key, {
          words: body.words || 12,
          index: body.index ?? 0,
          language: body.language || 'english',
          network: body.network || 'mainnet',
        });
      }
      if (app === 'wif') return btc.deriveBip85Wif(key, { index: body.index ?? 0, network: body.network || 'mainnet' });
      if (app === 'xprv') return btc.deriveBip85Xprv(key, { index: body.index ?? 0, network: body.network || 'mainnet' });
      if (app === 'hex') return btc.deriveBip85Hex(key, { bytes: body.bytes || 32, index: body.index ?? 0, network: body.network || 'mainnet' });
      throw new Error(`Unsupported BIP-85 application "${app}"`);
    }

    case '/api/multisig/generate':
      return btc.generateMultisigVault({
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
        return btc.deriveMultisigFromXpubs({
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
      return btc.createMultisigAddress({
        m: body.m || 2,
        pubkeys: items,
        scriptType: body.scriptType || 'p2wsh',
        network: body.network || 'mainnet',
        sortKeys: body.sortKeys !== false,
      });
    }

    case '/api/backup/encrypt':
      return btc.encryptWalletBackup(body.wallet, body.password, {
        label: body.label || '',
        N: body.N || 32768,
      });

    case '/api/backup/decrypt':
      return btc.decryptWalletBackup(body.envelope, body.password);

    case '/api/backup/watch-only':
      return btc.createWatchOnlyExport(body.wallet);

    case '/api/backup/csv':
      return { csv: btc.addressesToCsv(body.addresses || [], Boolean(body.includeSecrets)) };

    case '/api/backup/paper-wallet':
      return { html: await btc.generatePaperWalletHtml(body) };

    case '/api/bip38/encrypt':
      return btc.encryptBip38(body.privateKey, body.passphrase, {
        compressed: body.compressed,
        network: body.network || 'mainnet',
      });

    case '/api/bip38/decrypt': {
      const res = btc.decryptBip38(body.encrypted, body.passphrase, body.network || 'mainnet');
      return {
        privateKeyHex: res.privateKeyHex,
        wif: res.wif,
        compressed: res.compressed,
        address: res.address,
        network: res.network,
      };
    }

    case '/api/shamir/split':
      return btc.splitSecret(body.secret, Number(body.threshold || 2), Number(body.totalShares || 3), {
        encoding: body.encoding || 'utf8',
      });

    case '/api/shamir/reconstruct': {
      const res = btc.reconstructSecret(body.shares || [], { as: body.as || 'utf8' });
      return { ...res, secret: typeof res.secret === 'string' ? res.secret : btc.bytesToHex(res.secret) };
    }

    case '/api/sign/bip137':
      return btc.signBitcoinMessage(body.message, body.privateKey, {
        addressType: body.addressType || 'p2wpkh',
        network: body.network || 'mainnet',
      });

    case '/api/verify/bip137':
      return btc.verifyBitcoinMessage(body.message, body.address, body.signature, body.network || undefined);

    case '/api/sign/schnorr':
      return btc.signSchnorrMessage(body.message, body.privateKey, { isRawHash: Boolean(body.isRawHash) });

    case '/api/verify/schnorr':
      return btc.verifySchnorrMessage(body.message, body.pubkey, body.signature, { isRawHash: Boolean(body.isRawHash) });

    case '/api/sign/ecdsa':
      return btc.signEcdsaMessage(body.message, body.privateKey, { isRawHash: Boolean(body.isRawHash) });

    case '/api/verify/ecdsa':
      return btc.verifyEcdsaMessage(body.message, body.pubkey, body.signature, { isRawHash: Boolean(body.isRawHash) });

    case '/api/psbt/inspect':
      return btc.inspectPsbt(body.psbt, body.network || 'mainnet');

    case '/api/psbt/sign':
      return btc.signPsbt(body.psbt, body.privateKey, {
        network: body.network || 'mainnet',
        finalize: Boolean(body.finalize),
      });

    case '/api/psbt/combine':
      return btc.combinePsbts(body.psbts || [], body.network || 'mainnet');

    case '/api/psbt/finalize':
      return btc.finalizePsbt(body.psbt, body.network || 'mainnet');

    case '/api/fee/estimate':
      return btc.estimateTransactionFee(body);

    case '/api/algorithms/run':
      return btc.runAlgorithm(body.algorithm, body.input || '', body.options || {});

    case '/api/qr': {
      const uri = body.isPaymentUri
        ? btc.buildBip21Uri(body.text, { amount: body.amount, label: body.label, message: body.message })
        : String(body.text || '');
      const svg = await btc.generateQrSvg(uri, { width: 240, margin: 1 });
      const dataUrl = await btc.generateQrDataUrl(uri, { width: 280, margin: 1 });
      return { content: uri, svg, dataUrl };
    }

    case '/api/vanity/validate':
      return btc.validateVanityPattern(body.pattern, body.addressType, body.matchMode, Boolean(body.caseSensitive));

    case '/api/vanity/generate':
      return btc.generateVanityAddress({
        pattern: body.pattern,
        addressType: body.addressType || 'p2wpkh',
        matchMode: body.matchMode || 'prefix',
        network: body.network || 'mainnet',
        caseSensitive: Boolean(body.caseSensitive),
        maxAttempts: Math.min(Number(body.maxAttempts || 100000), 500000),
      });

    default:
      throw new Error(`Unknown operation: ${route}`);
  }
}
