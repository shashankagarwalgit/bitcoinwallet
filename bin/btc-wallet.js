#!/usr/bin/env node
import { Command } from 'commander';
import { select, input, password as passwordPrompt, confirm } from '@inquirer/prompts';
import fs from 'node:fs';
import { c, maskSecret } from '../src/utils.js';
import { writeSecretFile } from '../src/security.js';
import { listLanguages, generateMnemonicPhrase, validateMnemonicDetailed, mnemonicToSeedData } from '../src/mnemonic.js';
import {
  generatePrivateKeyBytes,
  generateMiniPrivateKey,
  formatPublicKeyDetails,
  inspectExtendedKey,
  convertExtendedKey,
} from '../src/keys.js';
import {
  generateSingleKeyWallet,
  inspectAddress,
  deriveAllAddressesFromPubkey,
} from '../src/addresses.js';
import { createRootNode, derivePath, deriveWatchOnlyFromXpub, generateFullHDWallet } from '../src/hd.js';
import {
  generateElectrumWallet,
  detectElectrumSeedType,
  buildFutureProofRecoveryKit,
  getFutureProofComparison,
} from '../src/electrum.js';
import { deriveBip85Mnemonic, deriveBip85Wif, deriveBip85Xprv, deriveBip85Hex } from '../src/bip85.js';
import { encryptBip38, decryptBip38 } from '../src/bip38.js';
import { generateMultisigVault, deriveMultisigFromXpubs, createMultisigAddress } from '../src/multisig.js';
import { splitSecret, reconstructSecret } from '../src/shamir.js';
import {
  encryptWalletBackup,
  decryptWalletBackup,
  createWatchOnlyExport,
  generatePaperWalletHtml,
} from '../src/backup.js';
import {
  signBitcoinMessage,
  verifyBitcoinMessage,
  signSchnorrMessage,
  verifySchnorrMessage,
  signEcdsaMessage,
  verifyEcdsaMessage,
} from '../src/signing.js';
import { inspectPsbt, signPsbt, combinePsbts, finalizePsbt, estimateTransactionFee } from '../src/psbt.js';
import { runAlgorithm, getAlgorithmOverview } from '../src/algorithms.js';
import { buildBip21Uri, generateQrTerminal, saveQrToFile } from '../src/qr.js';
import { generateVanityAddress, validateVanityPattern } from '../src/vanity.js';
import { startServer } from '../src/server.js';

function printJson(data) {
  console.log(JSON.stringify(data, null, 2));
}

function printBanner() {
  console.log(c.orange(c.bold('\n  ₿ BTC Wallet Lab — Offline Bitcoin Wallet Generator (Node.js)')));
  console.log(c.dim('  All keys generated locally with CSPRNG. Zero network requests.\n'));
}

function printHdWalletPretty(wallet, hideSecrets = false) {
  printBanner();
  console.log(`${c.bold('Network:')}            ${c.cyan(wallet.network)}`);
  console.log(`${c.bold('Language:')}           ${wallet.mnemonicLanguage} (${wallet.wordCount} words)`);
  console.log(`${c.bold('Entropy Source:')}     ${wallet.entropySource}`);
  console.log(`${c.bold('Master Fingerprint:')} ${c.yellow(wallet.masterFingerprint)}`);
  if (wallet.warning) {
    console.log(c.red(`\n  WARNING: ${wallet.warning}`));
  }
  console.log(`\n${c.bold('BIP-39 Seed Phrase:')}`);
  const words = wallet.mnemonic.split(' ');
  const shown = hideSecrets ? words.map(() => '•••••') : words;
  const rows = [];
  for (let i = 0; i < shown.length; i += 4) {
    rows.push(
      '  ' +
        shown
          .slice(i, i + 4)
          .map((w, j) => `${c.dim(String(i + j + 1).padStart(2, ' ') + '.')} ${c.green(w.padEnd(14, ' '))}`)
          .join(' '),
    );
  }
  console.log(rows.join('\n'));
  console.log(`\n${c.bold('Root xprv:')} ${hideSecrets ? maskSecret(wallet.rootXprv) : c.red(wallet.rootXprv)}`);
  console.log(`${c.bold('Root xpub:')} ${c.cyan(wallet.rootXpub)}`);

  for (const acct of Object.values(wallet.accounts)) {
    console.log(`\n${c.orange(c.bold(`── ${acct.standard} (${acct.addressType.toUpperCase()}) ── ${acct.accountPath}`))}`);
    console.log(`  ${c.dim(acct.slip0132PubPrefix + ':')} ${acct.slip0132Pub}`);
    console.log(`  ${c.dim('Descriptor:')} ${acct.receiveDescriptor}`);
    for (const a of acct.addresses) {
      console.log(`  ${c.dim(`[${a.index}]`)} ${c.bold(a.address)}`);
      if (!hideSecrets && a.wif) {
        console.log(`      ${c.dim('WIF:')} ${a.wif}`);
      }
    }
  }
  console.log('');
}

function printSingleWalletPretty(w, hideSecrets = false) {
  printBanner();
  console.log(`${c.bold('Network:')}            ${c.cyan(w.network)}`);
  if (w.miniKey) console.log(`${c.bold('Mini Private Key:')}   ${hideSecrets ? maskSecret(w.miniKey) : c.red(w.miniKey)}`);
  console.log(`${c.bold('Private Key (Hex):')}  ${hideSecrets ? maskSecret(w.privateKey.hex) : c.red(w.privateKey.hex)}`);
  console.log(`${c.bold('WIF (Compressed):')}   ${hideSecrets ? maskSecret(w.privateKey.wifCompressed) : c.red(w.privateKey.wifCompressed)}`);
  console.log(`${c.bold('WIF (Uncompressed):')} ${hideSecrets ? maskSecret(w.privateKey.wifUncompressed) : c.red(w.privateKey.wifUncompressed)}`);
  console.log(`${c.bold('Private (Decimal):')}  ${hideSecrets ? '••••' : w.privateKey.decimal}`);
  console.log(`${c.bold('Private (Base64):')}   ${hideSecrets ? '••••' : w.privateKey.base64}`);
  console.log(`\n${c.bold('PubKey (Compressed):')}   ${c.cyan(w.publicKey.compressed)}`);
  console.log(`${c.bold('PubKey (Uncompressed):')} ${w.publicKey.uncompressed}`);
  console.log(`${c.bold('PubKey (X-Only 32B):')}   ${w.publicKey.xOnly}`);
  console.log(`${c.bold('Taproot Tweaked Key:')}   ${w.publicKey.taprootTweakedXOnly} (parity=${w.publicKey.taprootTweakedParity})`);
  console.log(`${c.bold('HASH160 (Compressed):')}  ${w.publicKey.hash160Compressed}`);
  console.log(`${c.bold('Fingerprint:')}           ${c.yellow(w.publicKey.fingerprint)}`);
  console.log(`\n${c.orange(c.bold('── All Address Formats ──'))}`);
  for (const a of Object.values(w.addresses)) {
    console.log(`  ${c.bold(a.label)}:`);
    console.log(`    Address:    ${a.address ? c.green(a.address) : c.dim('(raw script only)')}`);
    console.log(`    Descriptor: ${c.dim(a.descriptor)}`);
  }
  console.log('');
}

function autoInspect(value, network = 'mainnet') {
  const clean = String(value || '').trim();
  if (/^(xpub|ypub|zpub|Ypub|Zpub|tpub|upub|vpub|Upub|Vpub|xprv|yprv|zprv|Yprv|Zprv|tprv|uprv|vprv|Uprv|Vprv)/.test(clean)) {
    return { detectedType: 'extended-key', ...inspectExtendedKey(clean) };
  }
  if (/^(02|03)[0-9a-fA-F]{64}$/.test(clean) || /^04[0-9a-fA-F]{128}$/.test(clean)) {
    return { detectedType: 'public-key', ...formatPublicKeyDetails(clean), addresses: deriveAllAddressesFromPubkey(clean, network) };
  }
  if (/^[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(clean) || /^S[1-9A-HJ-NP-Za-km-z]{21,29}$/.test(clean)) {
    return { detectedType: 'private-key', ...generateSingleKeyWallet(clean, network) };
  }
  if (/^[0-9a-fA-F]{64}$/.test(clean)) {
    // Could be 32-byte private key or x-only pubkey; inspect as private key + note
    return { detectedType: '32-byte-hex (interpreted as private key)', ...generateSingleKeyWallet(clean, network) };
  }
  return { detectedType: 'address', ...inspectAddress(clean) };
}

async function runInteractiveMenu() {
  printBanner();
  const action = await select({
    message: 'What would you like to do?',
    choices: [
      { name: 'Generate Full HD Wallet (BIP-39 + BIP-44/49/84/86)', value: 'hd' },
      { name: 'Generate Single Keypair (All Private/Public/Address Formats)', value: 'single' },
      { name: 'Generate M-of-N Multisig Vault (P2SH / P2SH-P2WSH / P2WSH / P2TR)', value: 'multisig' },
      { name: 'Inspect / Validate Address, Key, WIF, or xpub/zpub', value: 'inspect' },
      { name: 'Validate BIP-39 Seed Phrase', value: 'validate-mnemonic' },
      { name: 'Split Secret with Shamir (GF(256))', value: 'shamir-split' },
      { name: 'Encrypt Wallet / Private Key (BIP-38)', value: 'bip38' },
      { name: 'Generate Vanity Address', value: 'vanity' },
      { name: 'Launch Local Offline Web UI (127.0.0.1)', value: 'serve' },
      { name: 'Exit', value: 'exit' },
    ],
  });

  if (action === 'exit') return;

  if (action === 'serve') {
    const port = await input({ message: 'Local port:', default: '3847' });
    await startServer({ port: Number(port) });
    return;
  }

  if (action === 'hd') {
    const network = await select({
      message: 'Network:',
      choices: ['mainnet', 'testnet', 'signet', 'regtest'].map((n) => ({ name: n, value: n })),
    });
    const words = Number(await select({
      message: 'Seed phrase length:',
      choices: [
        { name: '24 words (256-bit security, recommended)', value: '24' },
        { name: '12 words (128-bit security)', value: '12' },
        { name: '18 words (192-bit security)', value: '18' },
      ],
    }));
    const language = await select({
      message: 'BIP-39 language:',
      choices: listLanguages().map((l) => ({ name: l, value: l })),
    });
    const passphrase = await passwordPrompt({ message: 'Optional BIP-39 passphrase (Enter to skip):', mask: '*' });
    const wallet = generateFullHDWallet({ network, words, language, passphrase, addressCount: 3 });
    printHdWalletPretty(wallet, false);
    const saveEnc = await confirm({ message: 'Save encrypted backup (.btcwallet.json)?', default: false });
    if (saveEnc) {
      const outPath = await input({ message: 'Output file path:', default: 'wallet.btcwallet.json' });
      const pwd = await passwordPrompt({ message: 'Encryption password:', mask: '*' });
      const { envelope, passwordStrength } = encryptWalletBackup(wallet, pwd);
      writeSecretFile(outPath, JSON.stringify(envelope, null, 2), { force: false });
      console.log(c.green(`Saved encrypted vault to ${outPath} (password strength: ${passwordStrength.label})`));
    }
    return;
  }

  if (action === 'single') {
    const network = await select({
      message: 'Network:',
      choices: ['mainnet', 'testnet', 'signet', 'regtest'].map((n) => ({ name: n, value: n })),
    });
    const priv = generatePrivateKeyBytes();
    printSingleWalletPretty(generateSingleKeyWallet(priv, network));
    return;
  }

  if (action === 'multisig') {
    const m = Number(await input({ message: 'Required signatures (M):', default: '2' }));
    const n = Number(await input({ message: 'Total cosigners (N):', default: '3' }));
    const scriptType = await select({
      message: 'Multisig script type:',
      choices: [
        { name: 'P2WSH Native SegWit (bc1q..., recommended)', value: 'p2wsh' },
        { name: 'P2SH-P2WSH Wrapped SegWit (3...)', value: 'p2sh-p2wsh' },
        { name: 'P2SH Legacy Multisig (3...)', value: 'p2sh' },
        { name: 'P2TR multi_a Tapscript (bc1p...)', value: 'p2tr-multi-a' },
      ],
    });
    const network = await select({
      message: 'Network:',
      choices: ['mainnet', 'testnet', 'signet', 'regtest'].map((x) => ({ name: x, value: x })),
    });
    const vault = generateMultisigVault({ m, n, scriptType, network, addressCount: 3 });
    printJson(vault);
    return;
  }

  if (action === 'inspect') {
    const val = await input({ message: 'Enter address, pubkey, WIF, hex key, or xpub/zpub:' });
    printJson(autoInspect(val));
    return;
  }

  if (action === 'validate-mnemonic') {
    const phrase = await input({ message: 'Enter BIP-39 mnemonic:' });
    printJson(validateMnemonicDetailed(phrase, 'auto'));
    return;
  }

  if (action === 'shamir-split') {
    const secret = await passwordPrompt({ message: 'Secret to split (mnemonic/WIF/text):', mask: '*' });
    const m = Number(await input({ message: 'Threshold (M):', default: '2' }));
    const n = Number(await input({ message: 'Total shares (N):', default: '3' }));
    printJson(splitSecret(secret, m, n));
    return;
  }

  if (action === 'bip38') {
    const key = await passwordPrompt({ message: 'Private key (WIF or hex):', mask: '*' });
    const pass = await passwordPrompt({ message: 'BIP-38 passphrase:', mask: '*' });
    console.log(c.dim('Running scrypt (N=16384, r=8, p=8)...'));
    printJson(encryptBip38(key, pass));
    return;
  }

  if (action === 'vanity') {
    const addressType = await select({
      message: 'Address type:',
      choices: ['p2wpkh', 'p2tr', 'p2pkh', 'p2sh-p2wpkh'].map((x) => ({ name: x, value: x })),
    });
    const pattern = await input({ message: 'Prefix pattern (excluding 1/3/bc1q/bc1p):', default: 'aa' });
    const res = await generateVanityAddress({ pattern, addressType, maxAttempts: 200000 });
    printJson(res);
  }
}

const program = new Command();
program
  .name('btc-wallet')
  .description('Offline-first Bitcoin wallet generator & cryptographic toolkit')
  .version('1.0.0');

// Default command: interactive menu when no subcommand passed
program.action(async () => {
  await runInteractiveMenu();
});

program
  .command('generate')
  .alias('hd')
  .description('Generate or restore a full HD wallet (BIP-39 + BIP-32 + BIP-44/49/84/86)')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('-w, --words <count>', 'Mnemonic words: 12|15|18|21|24', '24')
  .option('-l, --lang <language>', 'BIP-39 language', 'english')
  .option('-p, --passphrase <pass>', 'Optional BIP-39 passphrase', '')
  .option('-m, --mnemonic <phrase>', 'Restore from existing mnemonic')
  .option('-a, --account <idx>', 'Account index', '0')
  .option('-c, --count <num>', 'Addresses per standard', '3')
  .option('--extra-entropy <str>', 'Mix additional entropy with OS CSPRNG')
  .option('--dice <rolls>', 'Deterministic physical dice entropy (1-6)')
  .option('--coin <flips>', 'Deterministic physical coin entropy (0/1/H/T)')
  .option('--encrypt <password>', 'Write AES-256-GCM encrypted backup')
  .option('--out <file>', 'Write output JSON (or encrypted backup) to file')
  .option('--watch-only', 'Export watch-only wallet (strip private keys & mnemonic)')
  .option('--paper <file>', 'Write printable offline HTML paper wallet')
  .option('--hide-secrets', 'Mask private keys and seed words in terminal output')
  .option('--force', 'Allow overwriting existing output files')
  .option('--json', 'Output JSON')
  .action(async (opts) => {
    const wallet = generateFullHDWallet({
      network: opts.network,
      words: Number(opts.words),
      language: opts.lang,
      passphrase: opts.passphrase,
      mnemonic: opts.mnemonic,
      account: Number(opts.account),
      addressCount: Number(opts.count),
      extraEntropy: opts.extraEntropy,
      physicalInput: opts.dice || opts.coin,
      physicalMode: opts.dice ? 'dice' : 'coin',
    });

    const outputObj = opts.watchOnly ? createWatchOnlyExport(wallet) : wallet;

    if (opts.out) {
      if (opts.encrypt) {
        const { envelope, passwordStrength } = encryptWalletBackup(outputObj, opts.encrypt);
        const saved = writeSecretFile(opts.out, JSON.stringify(envelope, null, 2), { force: opts.force });
        if (!opts.json) console.log(c.green(`Encrypted backup saved: ${saved} (strength: ${passwordStrength.label})`));
      } else {
        const saved = writeSecretFile(opts.out, JSON.stringify(outputObj, null, 2), { force: opts.force });
        if (!opts.json) console.log(c.green(`Wallet saved: ${saved}`));
      }
    }

    if (opts.paper) {
      const firstSegwit = wallet.accounts.bip84.addresses[0];
      const html = await generatePaperWalletHtml({
        title: `Bitcoin HD Wallet (${wallet.network.toUpperCase()})`,
        network: wallet.network,
        addressType: 'P2WPKH (BIP-84)',
        address: firstSegwit.address,
        publicKey: firstSegwit.publicKeyHex,
        derivationPath: firstSegwit.path,
        secretLabel: 'First Receiving Private Key (WIF)',
        secretValue: opts.watchOnly ? '' : firstSegwit.wif,
        mnemonic: opts.watchOnly ? '' : wallet.mnemonic,
        descriptor: wallet.accounts.bip84.receiveDescriptor,
      });
      const saved = writeSecretFile(opts.paper, html, { force: opts.force });
      if (!opts.json) console.log(c.green(`Paper wallet HTML saved: ${saved}`));
    }

    if (opts.json) {
      printJson(outputObj);
    } else if (!opts.watchOnly) {
      printHdWalletPretty(wallet, opts.hideSecrets);
    } else {
      printJson(outputObj);
    }
  });

program
  .command('single')
  .description('Generate a single keypair (or import one) with ALL key formats and ALL address types')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('-k, --key <value>', 'Import existing hex/WIF/decimal/binary/mini private key')
  .option('--mini [length]', 'Generate Casascius mini private key (22|26|30)')
  .option('--extra-entropy <str>', 'Mix extra entropy with OS CSPRNG')
  .option('--hide-secrets', 'Mask secrets')
  .option('--json', 'Output JSON')
  .action((opts) => {
    let wallet;
    if (opts.mini) {
      const len = opts.mini === true ? 30 : Number(opts.mini);
      const m = generateMiniPrivateKey(len);
      wallet = { miniKey: m.miniKey, ...generateSingleKeyWallet(m.privateKey, opts.network) };
    } else if (opts.key) {
      wallet = generateSingleKeyWallet(opts.key, opts.network);
    } else {
      wallet = generateSingleKeyWallet(generatePrivateKeyBytes(opts.extraEntropy), opts.network);
    }
    if (opts.json) printJson(wallet);
    else printSingleWalletPretty(wallet, opts.hideSecrets);
  });

const mnemCmd = program.command('mnemonic').description('BIP-39 seed phrase tools');
mnemCmd
  .command('generate')
  .option('-w, --words <count>', '12|15|18|21|24', '24')
  .option('-l, --lang <language>', 'BIP-39 language', 'english')
  .option('--extra-entropy <str>', 'Extra entropy mixed with CSPRNG')
  .option('--dice <rolls>', 'Physical dice rolls (1-6)')
  .option('--coin <flips>', 'Physical coin flips (0/1/H/T)')
  .option('--json', 'Output JSON')
  .action((opts) => {
    const res = generateMnemonicPhrase({
      words: Number(opts.words),
      language: opts.lang,
      extraEntropy: opts.extraEntropy,
      physicalInput: opts.dice || opts.coin,
      physicalMode: opts.dice ? 'dice' : 'coin',
    });
    printJson(opts.json ? res : res);
  });

mnemCmd
  .command('validate <phrase>')
  .option('-l, --lang <language>', 'auto or BIP-39 language', 'auto')
  .option('-p, --passphrase <pass>', 'Optional passphrase to also derive seed', '')
  .option('--seed', 'Also output 512-bit seed hex and root xprv/xpub')
  .action((phrase, opts) => {
    const res = validateMnemonicDetailed(phrase, opts.lang);
    if (res.valid && opts.seed) {
      const sd = mnemonicToSeedData(res.normalized, opts.passphrase, res.language);
      res.seedHex = sd.seedHex;
      const root = createRootNode({ seed: sd.seed });
      res.masterFingerprint = root.masterFingerprint;
      res.rootXprv = root.xprv;
      res.rootXpub = root.xpub;
    }
    printJson(res);
  });

program
  .command('derive')
  .description('Derive custom BIP-32 path or watch-only addresses from xpub/ypub/zpub')
  .option('-m, --mnemonic <phrase>', 'BIP-39 mnemonic')
  .option('-s, --seed <hex>', 'BIP-32 seed hex')
  .option('--xpub <key>', 'Watch-only extended public key (xpub/ypub/zpub/tpub/upub/vpub)')
  .option('-p, --passphrase <pass>', 'BIP-39 passphrase', '')
  .option('--path <derivation>', 'Custom path, e.g. m/84\'/0\'/0\'/0/0')
  .option('-t, --type <addrType>', 'p2pkh | p2sh-p2wpkh | p2wpkh | p2tr')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('--change <0|1>', '0=receive, 1=change', '0')
  .option('--start <idx>', 'Start index', '0')
  .option('-c, --count <num>', 'Address count (watch-only)', '10')
  .action((opts) => {
    if (opts.xpub) {
      printJson(
        deriveWatchOnlyFromXpub(opts.xpub, {
          addressType: opts.type,
          network: opts.network,
          change: Number(opts.change),
          startIndex: Number(opts.start),
          count: Number(opts.count),
        }),
      );
      return;
    }
    const rootInfo = createRootNode({
      mnemonic: opts.mnemonic,
      seed: opts.seed,
      passphrase: opts.passphrase,
      network: opts.network,
    });
    printJson(derivePath(rootInfo, opts.path || "m/84'/0'/0'/0/0", opts.type || 'p2wpkh'));
  });

const electrumCmd = program
  .command('electrum')
  .description('Future-proof Electrum v2+ versioned seeds (zero BIP-39 deprecation warnings in Electrum)');
electrumCmd
  .command('generate')
  .description('Generate or restore an Electrum v2+ Native SegWit (100) or Standard (01) wallet')
  .option('-t, --type <seedType>', 'segwit (prefix 100) | standard (prefix 01)', 'segwit')
  .option('-w, --words <count>', '12 (132-bit) | 24 (264-bit)', '12')
  .option('-m, --mnemonic <phrase>', 'Restore existing Electrum versioned seed')
  .option('-p, --passphrase <pass>', 'Optional Electrum seed extension', '')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('-c, --count <num>', 'Addresses per chain', '5')
  .option('--extra-entropy <str>', 'Mix extra entropy with OS CSPRNG')
  .action((opts) => {
    printJson(
      generateElectrumWallet({
        seedType: opts.type,
        words: Number(opts.words),
        mnemonic: opts.mnemonic,
        passphrase: opts.passphrase,
        network: opts.network,
        addressCount: Number(opts.count),
        extraEntropy: opts.extraEntropy,
      }),
    );
  });
electrumCmd
  .command('detect <phrase>')
  .description('Detect whether a seed phrase is Electrum (100/01/101/102) or BIP-39-only')
  .action((phrase) => printJson(detectElectrumSeedType(phrase)));
electrumCmd
  .command('recovery-kit')
  .description('Generate Future-Proof Recovery Kit (Electrum SegWit + BIP-39 24w + BIP-380 Output Descriptors)')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('-p, --passphrase <pass>', 'Optional passphrase', '')
  .option('-c, --count <num>', 'Addresses per standard', '3')
  .action((opts) => {
    printJson(buildFutureProofRecoveryKit({ network: opts.network, passphrase: opts.passphrase, addressCount: Number(opts.count) }));
  });
electrumCmd
  .command('compare')
  .description('Explain Electrum v2 seeds vs BIP-39 vs Output Descriptors vs Taproot')
  .action(() => printJson(getFutureProofComparison()));

program
  .command('bip85')
  .description('Derive deterministic child entropy (BIP-85): mnemonic, wif, xprv, or hex')
  .option('-m, --mnemonic <phrase>', 'Master BIP-39 mnemonic')
  .option('--xprv <key>', 'Master BIP-32 xprv')
  .option('-p, --passphrase <pass>', 'BIP-39 passphrase', '')
  .option('--app <type>', 'bip39 | wif | xprv | hex', 'bip39')
  .option('-w, --words <count>', '12 | 18 | 24 (for bip39)', '12')
  .option('-b, --bytes <num>', '16..64 (for hex)', '32')
  .option('-i, --index <idx>', 'Child index', '0')
  .option('-l, --lang <language>', 'Language for bip39 child', 'english')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .action((opts) => {
    const key = opts.xprv || createRootNode({ mnemonic: opts.mnemonic, passphrase: opts.passphrase, network: opts.network }).xprv;
    const app = opts.app.toLowerCase();
    if (app === 'bip39') printJson(deriveBip85Mnemonic(key, { words: Number(opts.words), index: Number(opts.index), language: opts.lang, network: opts.network }));
    else if (app === 'wif') printJson(deriveBip85Wif(key, { index: Number(opts.index), network: opts.network }));
    else if (app === 'xprv') printJson(deriveBip85Xprv(key, { index: Number(opts.index), network: opts.network }));
    else if (app === 'hex') printJson(deriveBip85Hex(key, { bytes: Number(opts.bytes), index: Number(opts.index), network: opts.network }));
    else throw new Error(`Unknown BIP-85 app: ${opts.app}`);
  });

program
  .command('inspect <value>')
  .description('Auto-detect and inspect any Bitcoin address, public key, private key/WIF, or extended key')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .action((value, opts) => {
    printJson(autoInspect(value, opts.network));
  });

program
  .command('convert <xkey> <targetPrefix>')
  .description('Convert extended key SLIP-0132 prefix (e.g., xpub -> zpub, tpub -> vpub)')
  .action((xkey, targetPrefix) => {
    printJson(convertExtendedKey(xkey, targetPrefix));
  });

const msCmd = program.command('multisig').description('M-of-N multisig vault & coordinator tools');
msCmd
  .command('create')
  .description('Generate a brand-new M-of-N multisig vault with independent BIP-39 cosigners')
  .option('-m <threshold>', 'Required signatures', '2')
  .option('-n <total>', 'Total cosigners', '3')
  .option('-t, --type <scriptType>', 'p2sh | p2sh-p2wsh | p2wsh | p2tr-multi-a', 'p2wsh')
  .option('--network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('-w, --words <count>', 'Words per cosigner mnemonic', '24')
  .option('-c, --count <num>', 'Addresses to derive', '5')
  .option('--no-sort', 'Disable BIP-67 lexicographical key sorting')
  .option('--out <file>', 'Save vault JSON to file')
  .option('--encrypt <password>', 'Encrypt saved vault file')
  .option('--force', 'Overwrite existing file')
  .action((opts) => {
    const vault = generateMultisigVault({
      m: Number(opts.m),
      n: Number(opts.n),
      scriptType: opts.type,
      network: opts.network,
      words: Number(opts.words),
      addressCount: Number(opts.count),
      sortKeys: opts.sort,
    });
    if (opts.out) {
      const content = opts.encrypt
        ? JSON.stringify(encryptWalletBackup(vault, opts.encrypt).envelope, null, 2)
        : JSON.stringify(vault, null, 2);
      writeSecretFile(opts.out, content, { force: opts.force });
    }
    printJson(vault);
  });

msCmd
  .command('from-keys')
  .description('Build multisig address/descriptor from comma-separated pubkeys or xpubs/Zpubs')
  .requiredOption('-m <threshold>', 'Required signatures')
  .requiredOption('-k, --keys <csv>', 'Comma-separated compressed pubkeys or extended pubkeys')
  .option('-t, --type <scriptType>', 'p2sh | p2sh-p2wsh | p2wsh | p2tr-multi-a', 'p2wsh')
  .option('--network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('-c, --count <num>', 'Addresses to derive (when using xpubs)', '5')
  .option('--no-sort', 'Disable BIP-67 sorting')
  .action((opts) => {
    const keys = opts.keys.split(',').map((s) => s.trim()).filter(Boolean);
    const isXpubs = /^(xpub|ypub|zpub|Ypub|Zpub|tpub|upub|vpub|Upub|Vpub)/.test(keys[0] || '');
    if (isXpubs) {
      printJson(deriveMultisigFromXpubs({
        m: Number(opts.m),
        cosigners: keys,
        scriptType: opts.type,
        network: opts.network,
        count: Number(opts.count),
        sortKeys: opts.sort,
      }));
    } else {
      printJson(createMultisigAddress({
        m: Number(opts.m),
        pubkeys: keys,
        scriptType: opts.type,
        network: opts.network,
        sortKeys: opts.sort,
      }));
    }
  });

program
  .command('backup <walletFile> <outFile>')
  .description('Encrypt a wallet JSON file into an AES-256-GCM + scrypt vault backup')
  .option('-p, --password <pwd>', 'Encryption password')
  .option('--label <label>', 'Optional metadata label', '')
  .option('--force', 'Overwrite existing file')
  .action(async (walletFile, outFile, opts) => {
    const wallet = JSON.parse(fs.readFileSync(walletFile, 'utf8'));
    const pwd = opts.password || (await passwordPrompt({ message: 'Backup encryption password:', mask: '*' }));
    const { envelope, passwordStrength } = encryptWalletBackup(wallet, pwd, { label: opts.label });
    const saved = writeSecretFile(outFile, JSON.stringify(envelope, null, 2), { force: opts.force });
    console.log(c.green(`Saved encrypted backup to ${saved} (password strength: ${passwordStrength.label})`));
  });

program
  .command('restore <backupFile>')
  .description('Decrypt and verify an AES-256-GCM encrypted wallet backup')
  .option('-p, --password <pwd>', 'Decryption password')
  .action(async (backupFile, opts) => {
    const raw = fs.readFileSync(backupFile, 'utf8');
    const pwd = opts.password || (await passwordPrompt({ message: 'Decryption password:', mask: '*' }));
    printJson(decryptWalletBackup(raw, pwd));
  });

const bip38Cmd = program.command('bip38').description('BIP-38 passphrase-protected private keys (6P...)');
bip38Cmd
  .command('encrypt <privateKey>')
  .requiredOption('-p, --passphrase <pass>', 'Passphrase')
  .option('--uncompressed', 'Encrypt as uncompressed key')
  .option('-n, --network <net>', 'mainnet | testnet', 'mainnet')
  .action((key, opts) => {
    printJson(encryptBip38(key, opts.passphrase, { compressed: opts.uncompressed ? false : undefined, network: opts.network }));
  });
bip38Cmd
  .command('decrypt <encrypted>')
  .requiredOption('-p, --passphrase <pass>', 'Passphrase')
  .option('-n, --network <net>', 'mainnet | testnet', 'mainnet')
  .action((enc, opts) => {
    const res = decryptBip38(enc, opts.passphrase, opts.network);
    printJson({ privateKeyHex: res.privateKeyHex, wif: res.wif, compressed: res.compressed, address: res.address, network: res.network });
  });

const shamirCmd = program.command('shamir').description('Shamir Secret Sharing over GF(256) (BSM1 checksummed shares)');
shamirCmd
  .command('split <secret>')
  .option('-m <threshold>', 'Minimum shares to recover', '2')
  .option('-n <total>', 'Total shares to generate', '3')
  .option('--encoding <enc>', 'utf8 | hex', 'utf8')
  .action((secret, opts) => {
    printJson(splitSecret(secret, Number(opts.m), Number(opts.n), { encoding: opts.encoding }));
  });
shamirCmd
  .command('reconstruct <shares...>')
  .option('--as <fmt>', 'utf8 | hex', 'utf8')
  .action((shares, opts) => {
    printJson(reconstructSecret(shares, { as: opts.as }));
  });

program
  .command('sign <message>')
  .description('Sign a message (BIP-137 Bitcoin message, BIP-340 Schnorr, or ECDSA)')
  .requiredOption('-k, --key <privKey>', 'Private key (WIF or hex)')
  .option('--scheme <scheme>', 'bip137 | schnorr | ecdsa', 'bip137')
  .option('-t, --type <addrType>', 'p2pkh | p2pkh-uncompressed | p2sh-p2wpkh | p2wpkh', 'p2wpkh')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('--raw-hash', 'Treat message as 32-byte hex hash (schnorr/ecdsa)')
  .action((message, opts) => {
    const s = opts.scheme.toLowerCase();
    if (s === 'schnorr') printJson(signSchnorrMessage(message, opts.key, { isRawHash: opts.rawHash }));
    else if (s === 'ecdsa') printJson(signEcdsaMessage(message, opts.key, { isRawHash: opts.rawHash }));
    else printJson(signBitcoinMessage(message, opts.key, { addressType: opts.type, network: opts.network }));
  });

program
  .command('verify <message> <signature>')
  .description('Verify a BIP-137, BIP-340 Schnorr, or ECDSA signature')
  .option('--scheme <scheme>', 'bip137 | schnorr | ecdsa', 'bip137')
  .option('-a, --address <addr>', 'Bitcoin address (for bip137)')
  .option('--pubkey <hex>', 'Public key hex (x-only for schnorr, compressed for ecdsa)')
  .option('-n, --network <net>', 'Optional network override')
  .option('--raw-hash', 'Treat message as 32-byte hex hash (schnorr/ecdsa)')
  .action((message, sig, opts) => {
    const s = opts.scheme.toLowerCase();
    if (s === 'schnorr') printJson(verifySchnorrMessage(message, opts.pubkey, sig, { isRawHash: opts.rawHash }));
    else if (s === 'ecdsa') printJson(verifyEcdsaMessage(message, opts.pubkey, sig, { isRawHash: opts.rawHash }));
    else printJson(verifyBitcoinMessage(message, opts.address, sig, opts.network));
  });

const psbtCmd = program.command('psbt').description('BIP-174 PSBT inspection, signing, combining, finalization & fee estimation');
psbtCmd.command('inspect <psbt>').option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet').action((p, o) => printJson(inspectPsbt(p, o.network)));
psbtCmd.command('sign <psbt>').requiredOption('-k, --key <privKey>', 'WIF or hex private key').option('-n, --network <net>', 'mainnet', 'mainnet').option('--finalize', 'Finalize and extract raw tx').action((p, o) => printJson(signPsbt(p, o.key, { network: o.network, finalize: o.finalize })));
psbtCmd.command('combine <psbts...>').option('-n, --network <net>', 'mainnet', 'mainnet').action((ps, o) => printJson(combinePsbts(ps, o.network)));
psbtCmd.command('finalize <psbt>').option('-n, --network <net>', 'mainnet', 'mainnet').action((p, o) => printJson(finalizePsbt(p, o.network)));
psbtCmd
  .command('fee')
  .option('--inputs <num>', 'Input count', '1')
  .option('--outputs <num>', 'Output count', '2')
  .option('--input-type <type>', 'p2pkh | p2sh-p2wpkh | p2wpkh | p2tr | p2sh-multisig | p2wsh-multisig', 'p2wpkh')
  .option('--output-type <type>', 'Output type (defaults to input type)')
  .option('--rate <satVb>', 'Fee rate sat/vB', '10')
  .option('-m <m>', 'Multisig M', '2')
  .option('-n <n>', 'Multisig N', '3')
  .action((o) => printJson(estimateTransactionFee({
    inputs: Number(o.inputs),
    outputs: Number(o.outputs),
    inputType: o.inputType,
    outputType: o.outputType,
    feeRateSatPerVb: Number(o.rate),
    m: Number(o.m),
    n: Number(o.n),
  })));

program
  .command('algo <name> [input]')
  .description('Run cryptographic algorithm (or "info" for curve & algorithm comparison)')
  .option('--encoding <enc>', 'utf8 | hex | auto', 'utf8')
  .option('--key <key>', 'HMAC key')
  .option('--salt <salt>', 'PBKDF2 salt', 'mnemonic')
  .option('--tag <tag>', 'BIP-340 tagged hash tag', 'TapTweak')
  .option('--hrp <hrp>', 'Bech32 HRP', 'bc')
  .action((name, val, opts) => {
    if (name === 'info') printJson(getAlgorithmOverview());
    else printJson(runAlgorithm(name, val || '', opts));
  });

program
  .command('qr <text>')
  .description('Generate QR code (terminal Unicode, or PNG/SVG file) with optional BIP-21 URI')
  .option('--amount <btc>', 'BIP-21 amount in BTC')
  .option('--label <label>', 'BIP-21 label')
  .option('--message <msg>', 'BIP-21 message')
  .option('--out <file>', 'Save to .png or .svg file')
  .action(async (text, opts) => {
    const uri = (opts.amount || opts.label || opts.message)
      ? buildBip21Uri(text, { amount: opts.amount, label: opts.label, message: opts.message })
      : text;
    if (opts.out) {
      const saved = await saveQrToFile(uri, opts.out);
      console.log(c.green(`Saved QR code (${uri}) to ${saved}`));
    } else {
      console.log(c.dim(uri));
      console.log(await generateQrTerminal(uri));
    }
  });

program
  .command('vanity <pattern>')
  .description('Multi-core vanity Bitcoin address generator')
  .option('-t, --type <addrType>', 'p2pkh | p2sh-p2wpkh | p2wpkh | p2tr', 'p2wpkh')
  .option('--mode <mode>', 'prefix | suffix | contains', 'prefix')
  .option('-n, --network <net>', 'mainnet | testnet | signet | regtest', 'mainnet')
  .option('--case-sensitive', 'Case-sensitive match (Base58 only)')
  .option('--threads <num>', 'Worker threads')
  .option('--max <attempts>', 'Maximum attempts safety cap', '500000')
  .action(async (pattern, opts) => {
    const check = validateVanityPattern(pattern, opts.type, opts.mode, Boolean(opts.caseSensitive));
    console.error(c.dim(`Searching "${check.pattern}" (${check.alphabet}, expected ~${Math.round(check.expectedAttempts).toLocaleString()} attempts — ${check.difficultyLabel})...`));
    const res = await generateVanityAddress({
      pattern,
      addressType: opts.type,
      matchMode: opts.mode,
      network: opts.network,
      caseSensitive: Boolean(opts.caseSensitive),
      threads: opts.threads ? Number(opts.threads) : undefined,
      maxAttempts: Number(opts.max),
      onProgress: (s) => {
        if (process.stderr.isTTY) {
          process.stderr.write(`\r  Attempts: ${s.attempts.toLocaleString()} | ${s.rate.toLocaleString()} keys/s`);
        }
      },
    });
    if (process.stderr.isTTY) process.stderr.write('\n');
    printJson(res);
  });

program
  .command('serve')
  .description('Start local-only offline Web UI (127.0.0.1, zero external requests)')
  .option('-p, --port <port>', 'Port number', '3847')
  .action(async (opts) => {
    await startServer({ port: Number(opts.port) });
  });

program.parseAsync(process.argv).catch((err) => {
  console.error(c.red(`Error: ${err.message}`));
  process.exit(1);
});
