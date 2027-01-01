import { dispatchLocal } from './client-engine.js';
import { WIKI_CATEGORIES, WIKI_SECTIONS } from './wiki-data.js';

const $ = (id) => document.getElementById(id);

let lastElectrumWallet = null;
let lastHdWallet = null;
let lastSingleWallet = null;
let lastMultisigVault = null;
let lastBackupEnvelope = null;
let hideSecrets = false;
let activeWikiCategory = 'all';

function toast(msg, isError = false) {
  const el = $('toast');
  el.textContent = msg;
  el.style.borderColor = isError ? '#ef4444' : '#f7931a';
  el.classList.remove('hidden');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add('hidden'), 2800);
}

/**
 * 100% client-side execution via src/browser.js (works on GitHub Pages, offline files, and localhost!).
 */
async function api(route, payload = {}) {
  return dispatchLocal(route, payload || {});
}

function getNetwork() {
  return $('global-network').value;
}

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function mk(tag, attrs = {}, children = []) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else el.setAttribute(k, v);
  }
  for (const child of children) {
    if (child !== null && child !== undefined) {
      el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
  }
  return el;
}

function copyBtn(value, label = 'Copy') {
  return mk('button', {
    className: 'btn btn-xs',
    text: label,
    onClick: async () => {
      await navigator.clipboard.writeText(String(value));
      toast('Copied to clipboard');
    },
  });
}

function renderJson(targetId, data) {
  const el = $(targetId);
  clearEl(el);
  el.appendChild(mk('pre', { className: 'json', text: JSON.stringify(data, null, 2) }));
}

function downloadFile(filename, content, mime = 'application/json') {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function openPaperWalletHtml(html) {
  const blob = new Blob([html], { type: 'text/html' });
  const url = URL.createObjectURL(blob);
  window.open(url, '_blank', 'noopener,noreferrer');
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function switchTab(tabId) {
  document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tabId));
  document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tabId}`));
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

// --- WIKI RENDERER ---
function renderWikiCategories() {
  const container = $('wiki-cats');
  clearEl(container);
  const allCats = [{ id: 'all', label: 'All Sections' }, ...WIKI_CATEGORIES];
  for (const cat of allCats) {
    container.appendChild(
      mk('button', {
        className: `wiki-cat${activeWikiCategory === cat.id ? ' active' : ''}`,
        text: cat.label,
        onClick: () => {
          activeWikiCategory = cat.id;
          renderWikiCategories();
          renderWikiArticles();
        },
      }),
    );
  }
}

function renderWikiArticles() {
  const out = $('wiki-output');
  clearEl(out);
  const query = ($('wiki-search').value || '').trim().toLowerCase();

  const matches = WIKI_SECTIONS.filter((sec) => {
    if (activeWikiCategory !== 'all' && sec.category !== activeWikiCategory) return false;
    if (!query) return true;
    const hay = [
      sec.title,
      sec.summary,
      ...(sec.paragraphs || []),
      ...(sec.bullets || []),
      sec.code || '',
      sec.table ? sec.table.headers.join(' ') + ' ' + sec.table.rows.map((r) => r.join(' ')).join(' ') : '',
    ]
      .join(' ')
      .toLowerCase();
    return hay.includes(query);
  });

  if (matches.length === 0) {
    out.appendChild(mk('div', { className: 'card wiki-empty', text: `No wiki entries matched "${query}".` }));
    return;
  }

  for (const sec of matches) {
    const art = mk('article', { className: 'wiki-article', id: `wiki-${sec.id}` });
    art.appendChild(mk('h3', { text: sec.title }));
    if (sec.summary) art.appendChild(mk('p', { className: 'wiki-summary', text: sec.summary }));
    for (const p of sec.paragraphs || []) {
      art.appendChild(mk('p', { text: p }));
    }
    if (sec.bullets?.length) {
      const ul = mk('ul');
      for (const b of sec.bullets) ul.appendChild(mk('li', { text: b }));
      art.appendChild(ul);
    }
    if (sec.table) {
      const wrap = mk('div', { className: 'wiki-table-wrap' });
      const tbl = mk('table', { className: 'wiki-table' });
      const thead = mk('thead');
      const htr = mk('tr');
      for (const h of sec.table.headers) htr.appendChild(mk('th', { text: h }));
      thead.appendChild(htr);
      tbl.appendChild(thead);
      const tbody = mk('tbody');
      for (const row of sec.table.rows) {
        const tr = mk('tr');
        for (const cell of row) tr.appendChild(mk('td', { text: cell }));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      art.appendChild(wrap);
    }
    if (sec.code) {
      art.appendChild(
        mk('div', { className: 'wiki-code-head' }, [
          mk('span', { text: 'Example' }),
          copyBtn(sec.code, 'Copy Code'),
        ]),
      );
      art.appendChild(mk('pre', { className: 'json', text: sec.code }));
    }
    out.appendChild(art);
  }
}

$('wiki-search').addEventListener('input', renderWikiArticles);

// --- INITIALIZATION ---
async function init() {
  try {
    const meta = await api('/api/meta');
    const langSel = $('hd-lang');
    clearEl(langSel);
    for (const lang of meta.languages) {
      langSel.appendChild(mk('option', { value: lang, text: lang }));
    }
    langSel.value = 'english';
    renderWikiCategories();
    renderWikiArticles();
  } catch (err) {
    toast(`Initialization error: ${err.message}`, true);
  }
}

// --- ELECTRUM & FUTURE-PROOF ---
function renderElectrumWallet(wallet) {
  const out = $('el-output');
  clearEl(out);
  const card = mk('div', { className: 'card' });
  card.appendChild(
    mk('div', { className: 'acct-header' }, [
      mk('div', { className: 'acct-title', text: `${wallet.standard} — ZERO Electrum Warnings` }),
      copyBtn(wallet.mnemonic, 'Copy Electrum Seed'),
    ]),
  );

  const grid = mk('div', { className: 'word-grid' });
  wallet.mnemonic.split(' ').forEach((w, i) => {
    grid.appendChild(mk('div', { className: 'word-chip' }, [mk('span', { className: 'idx', text: String(i + 1) }), mk('span', { text: w })]));
  });
  card.appendChild(grid);

  const tbl = mk('table', { className: 'kv-table mt' });
  const rows = [
    ['Network', wallet.network, false],
    ['Seed Version Prefix', `${wallet.seedPrefix} (${wallet.electrumSeedType}) — ${wallet.versionHashHex}`, false],
    ['Derivation Path', wallet.derivationPath, false],
    ['Master Fingerprint', wallet.masterFingerprint, false],
    ['Salt Mode', wallet.saltMode, false],
    [wallet.accountSlip0132PubPrefix, wallet.accountSlip0132Pub, false],
    [wallet.accountSlip0132PrvPrefix, wallet.accountSlip0132Prv, true],
    ['Receive Descriptor', wallet.receiveDescriptor, false],
    ['Change Descriptor', wallet.changeDescriptor, false],
  ];
  for (const [k, v, sec] of rows) {
    tbl.appendChild(
      mk('tr', {}, [
        mk('th', { text: k }),
        mk('td', { className: sec ? 'secret-text' : '' }, [v, ' ', copyBtn(v, 'Copy')]),
      ]),
    );
  }
  card.appendChild(tbl);

  const guide = mk('div', { className: 'ok-box mt' });
  guide.appendChild(mk('strong', { text: 'How to restore in Electrum with ZERO warnings:' }));
  const ul = mk('ul', { style: 'margin:6px 0 0;padding-left:20px;' });
  for (const step of wallet.electrumRestoreGuide) ul.appendChild(mk('li', { text: step }));
  guide.appendChild(ul);
  card.appendChild(guide);

  card.appendChild(mk('h3', { text: 'Receiving Addresses' }));
  const at = mk('table', { className: 'kv-table' });
  for (const a of wallet.receiveAddresses) {
    at.appendChild(
      mk('tr', {}, [
        mk('th', { text: `#${a.index} (${a.path})` }),
        mk('td', {}, [
          mk('div', {}, [mk('strong', { text: a.address }), ' ', copyBtn(a.address, 'Copy')]),
          mk('div', { className: 'secret-text', text: `WIF: ${a.wif}` }),
        ]),
      ]),
    );
  }
  card.appendChild(at);
  out.appendChild(card);
}

$('btn-el-generate').addEventListener('click', async () => {
  try {
    toast('Finding versioned Electrum seed...');
    lastElectrumWallet = await api('/api/electrum/generate', {
      seedType: $('el-type').value,
      words: Number($('el-words').value),
      addressCount: Number($('el-count').value),
      passphrase: $('el-passphrase').value,
      mnemonic: $('el-mnemonic-in').value.trim() || undefined,
      extraEntropy: $('el-extra-entropy').value || undefined,
      network: getNetwork(),
    });
    renderElectrumWallet(lastElectrumWallet);
    $('bk-wallet-in').value = JSON.stringify(lastElectrumWallet, null, 2);
    toast(`Electrum (${lastElectrumWallet.seedPrefix}) wallet ready`);
  } catch (e) {
    toast(e.message, true);
  }
});

$('btn-el-kit').addEventListener('click', async () => {
  try {
    toast('Building Future-Proof Recovery Kit...');
    const kit = await api('/api/electrum/recovery-kit', {
      network: getNetwork(),
      passphrase: $('el-passphrase').value,
      electrumSeedType: $('el-type').value,
      electrumWords: Number($('el-words').value),
      addressCount: 3,
    });
    lastElectrumWallet = kit.electrum;
    lastHdWallet = kit.bip39;
    $('bk-wallet-in').value = JSON.stringify(kit, null, 2);
    renderJson('el-output', kit);
    toast('Future-Proof Recovery Kit created & loaded in Backup tab');
  } catch (e) {
    toast(e.message, true);
  }
});

$('btn-el-detect').addEventListener('click', async () => {
  try {
    renderJson('el-output', await api('/api/electrum/detect', { mnemonic: $('el-mnemonic-in').value }));
  } catch (e) {
    toast(e.message, true);
  }
});

$('btn-el-paper').addEventListener('click', async () => {
  if (!lastElectrumWallet) return toast('Generate an Electrum wallet first', true);
  const first = lastElectrumWallet.receiveAddresses[0];
  const { html } = await api('/api/backup/paper-wallet', {
    title: `Electrum ${lastElectrumWallet.standard}`,
    network: lastElectrumWallet.network,
    addressType: lastElectrumWallet.addressType.toUpperCase(),
    address: first.address,
    publicKey: first.publicKeyHex,
    derivationPath: first.path,
    secretLabel: 'First Receiving Private Key (WIF)',
    secretValue: first.wif,
    mnemonicLabel: `Electrum v2+ Seed (prefix ${lastElectrumWallet.seedPrefix} — leave BIP39 unchecked)`,
    mnemonic: lastElectrumWallet.mnemonic,
    descriptor: lastElectrumWallet.receiveDescriptor,
  });
  openPaperWalletHtml(html);
});

$('btn-el-compare').addEventListener('click', async () => {
  renderJson('el-output', await api('/api/electrum/compare'));
});

$('btn-el-open-wiki').addEventListener('click', () => {
  activeWikiCategory = 'overview';
  renderWikiCategories();
  renderWikiArticles();
  switchTab('wiki');
});

// --- HD WALLET (BIP-39) ---
function renderHdWallet(wallet) {
  const out = $('hd-output');
  clearEl(out);
  const secretClass = hideSecrets ? 'secret-text masked' : 'secret-text';

  if (wallet.warning) {
    out.appendChild(mk('div', { className: 'warn-box', text: `WARNING: ${wallet.warning}` }));
  }

  const card = mk('div', { className: 'card' });
  card.appendChild(
    mk('div', { className: 'acct-header' }, [
      mk('div', { className: 'acct-title', text: `BIP-39 Seed Phrase (${wallet.wordCount} words — ${wallet.mnemonicLanguage})` }),
      copyBtn(wallet.mnemonic, 'Copy Seed Phrase'),
    ]),
  );

  const grid = mk('div', { className: hideSecrets ? 'word-grid masked' : 'word-grid' });
  wallet.mnemonic.split(' ').forEach((w, i) => {
    grid.appendChild(mk('div', { className: 'word-chip' }, [mk('span', { className: 'idx', text: String(i + 1) }), mk('span', { text: w })]));
  });
  card.appendChild(grid);

  const table = mk('table', { className: 'kv-table mt' });
  for (const [k, v, sec] of [
    ['Network', wallet.network, false],
    ['Entropy Source', wallet.entropySource, false],
    ['Master Fingerprint', wallet.masterFingerprint, false],
    ['BIP-39 Seed (512-bit)', wallet.seedHex, true],
    ['Root Extended Private Key', wallet.rootXprv, true],
    ['Root Extended Public Key', wallet.rootXpub, false],
  ]) {
    table.appendChild(mk('tr', {}, [mk('th', { text: k }), mk('td', { className: sec ? secretClass : '', text: v })]));
  }
  card.appendChild(table);
  out.appendChild(card);

  for (const acct of Object.values(wallet.accounts)) {
    const ab = mk('div', { className: 'acct-block' });
    ab.appendChild(
      mk('div', { className: 'acct-header' }, [
        mk('div', { className: 'acct-title', text: `${acct.standard} — ${acct.addressType.toUpperCase()} (${acct.accountPath})` }),
        copyBtn(acct.slip0132Pub, `Copy ${acct.slip0132PubPrefix}`),
      ]),
    );
    const metaTbl = mk('table', { className: 'kv-table' });
    metaTbl.appendChild(mk('tr', {}, [mk('th', { text: acct.slip0132PubPrefix }), mk('td', { text: acct.slip0132Pub })]));
    metaTbl.appendChild(mk('tr', {}, [mk('th', { text: 'Receive Descriptor' }), mk('td', { text: acct.receiveDescriptor })]));
    ab.appendChild(metaTbl);

    const addrTbl = mk('table', { className: 'kv-table mt' });
    for (const a of acct.addresses) {
      addrTbl.appendChild(
        mk('tr', {}, [
          mk('th', { text: `#${a.index} (${a.path})` }),
          mk('td', {}, [
            mk('div', {}, [mk('strong', { text: a.address }), ' ', copyBtn(a.address, 'Copy')]),
            mk('div', { className: secretClass, text: `WIF: ${a.wif}` }),
          ]),
        ]),
      );
    }
    ab.appendChild(addrTbl);
    out.appendChild(ab);
  }
}

$('btn-hd-generate').addEventListener('click', async () => {
  try {
    lastHdWallet = await api('/api/wallet/hd', {
      network: getNetwork(),
      words: Number($('hd-words').value),
      language: $('hd-lang').value,
      account: Number($('hd-account').value),
      addressCount: Number($('hd-count').value),
      passphrase: $('hd-passphrase').value,
      extraEntropy: $('hd-extra-entropy').value || undefined,
      mnemonic: $('hd-mnemonic-in').value.trim() || undefined,
      physicalInput: $('hd-phys-input').value.trim() || undefined,
      physicalMode: $('hd-phys-mode').value,
    });
    renderHdWallet(lastHdWallet);
    toast('BIP-39 HD wallet generated locally');
  } catch (err) {
    toast(err.message, true);
  }
});

$('btn-hd-toggle-secrets').addEventListener('click', () => {
  hideSecrets = !hideSecrets;
  if (lastHdWallet) renderHdWallet(lastHdWallet);
});

$('btn-hd-watchonly').addEventListener('click', async () => {
  if (!lastHdWallet) return toast('Generate an HD wallet first', true);
  const wo = await api('/api/backup/watch-only', { wallet: lastHdWallet });
  downloadFile(`watch-only-${lastHdWallet.masterFingerprint}.json`, JSON.stringify(wo, null, 2));
});

$('btn-hd-csv').addEventListener('click', async () => {
  if (!lastHdWallet) return toast('Generate an HD wallet first', true);
  const { csv } = await api('/api/backup/csv', {
    addresses: lastHdWallet.accounts.bip84.addresses,
    includeSecrets: false,
  });
  downloadFile(`bip84-addresses-${lastHdWallet.masterFingerprint}.csv`, csv, 'text/csv');
});

$('btn-hd-paper').addEventListener('click', async () => {
  if (!lastHdWallet) return toast('Generate an HD wallet first', true);
  const first = lastHdWallet.accounts.bip84.addresses[0];
  const { html } = await api('/api/backup/paper-wallet', {
    title: `Bitcoin HD Wallet (${lastHdWallet.network.toUpperCase()})`,
    network: lastHdWallet.network,
    addressType: 'P2WPKH (BIP-84)',
    address: first.address,
    publicKey: first.publicKeyHex,
    derivationPath: first.path,
    secretLabel: 'First Receiving Private Key (WIF)',
    secretValue: first.wif,
    mnemonic: lastHdWallet.mnemonic,
    descriptor: lastHdWallet.accounts.bip84.receiveDescriptor,
  });
  openPaperWalletHtml(html);
});

$('btn-hd-send-backup').addEventListener('click', () => {
  if (!lastHdWallet) return toast('Generate an HD wallet first', true);
  $('bk-wallet-in').value = JSON.stringify(lastHdWallet, null, 2);
  switchTab('backup');
  toast('Wallet loaded into Encrypted Backup tab');
});

// --- SINGLE KEY ---
async function runSingle(mode = 'normal') {
  try {
    lastSingleWallet = await api('/api/wallet/single', {
      mode,
      network: getNetwork(),
      privateKey: mode === 'mini' ? undefined : $('single-key-in').value.trim() || undefined,
      extraEntropy: $('single-extra-entropy').value || undefined,
    });
    const out = $('single-output');
    clearEl(out);
    const card = mk('div', { className: 'card' });
    card.appendChild(mk('h3', { text: 'Private & Public Key Formats' }));
    const tbl = mk('table', { className: 'kv-table' });
    const w = lastSingleWallet;
    const rows = [
      ...(w.miniKey ? [['Mini Private Key', w.miniKey, true]] : []),
      ['Private Key (Hex)', w.privateKey.hex, true],
      ['WIF (Compressed)', w.privateKey.wifCompressed, true],
      ['WIF (Uncompressed)', w.privateKey.wifUncompressed, true],
      ['Private Key (Decimal)', w.privateKey.decimal, true],
      ['Private Key (Base64)', w.privateKey.base64, true],
      ['Public Key (Compressed 33B)', w.publicKey.compressed, false],
      ['Public Key (Uncompressed 65B)', w.publicKey.uncompressed, false],
      ['Public Key (X-Only 32B)', w.publicKey.xOnly, false],
      ['Taproot Tweaked Key (Q)', `${w.publicKey.taprootTweakedXOnly} (parity=${w.publicKey.taprootTweakedParity})`, false],
      ['HASH160 (Compressed)', w.publicKey.hash160Compressed, false],
      ['Fingerprint', w.publicKey.fingerprint, false],
    ];
    for (const [k, v, sec] of rows) {
      tbl.appendChild(mk('tr', {}, [mk('th', { text: k }), mk('td', { className: sec ? 'secret-text' : '' }, [v, ' ', copyBtn(v, 'Copy')])]));
    }
    card.appendChild(tbl);
    card.appendChild(mk('h3', { text: 'All Derived Address Types' }));
    const at = mk('table', { className: 'kv-table' });
    for (const a of Object.values(w.addresses)) {
      at.appendChild(
        mk('tr', {}, [
          mk('th', { text: a.label }),
          mk('td', {}, [
            a.address ? mk('div', {}, [mk('strong', { text: a.address }), ' ', copyBtn(a.address, 'Copy')]) : mk('div', { text: '(raw script only — no Base58/Bech32 address)' }),
            mk('div', { text: `Descriptor: ${a.descriptor}` }),
          ]),
        ]),
      );
    }
    card.appendChild(at);
    out.appendChild(card);
  } catch (err) {
    toast(err.message, true);
  }
}

$('btn-single-gen').addEventListener('click', () => runSingle('normal'));
$('btn-single-mini').addEventListener('click', () => runSingle('mini'));
$('btn-single-paper').addEventListener('click', async () => {
  if (!lastSingleWallet) return toast('Generate a key first', true);
  const { html } = await api('/api/backup/paper-wallet', {
    title: 'Single-Key Bitcoin Paper Wallet',
    network: lastSingleWallet.network,
    addressType: 'P2WPKH (Native SegWit)',
    address: lastSingleWallet.addresses.p2wpkh.address,
    publicKey: lastSingleWallet.publicKey.compressed,
    secretLabel: 'Private Key (WIF Compressed)',
    secretValue: lastSingleWallet.privateKey.wifCompressed,
    descriptor: lastSingleWallet.addresses.p2wpkh.descriptor,
  });
  openPaperWalletHtml(html);
});

// --- INSPECT / CONVERT / WATCH-ONLY / BIP-85 ---
$('btn-inspect-addr').addEventListener('click', async () => {
  try { renderJson('inspect-output', await api('/api/inspect/address', { address: $('inspect-in').value })); }
  catch (e) { toast(e.message, true); }
});
$('btn-inspect-pub').addEventListener('click', async () => {
  try { renderJson('inspect-output', await api('/api/inspect/pubkey', { pubkey: $('inspect-in').value, network: getNetwork() })); }
  catch (e) { toast(e.message, true); }
});
$('btn-inspect-priv').addEventListener('click', async () => {
  try { renderJson('inspect-output', await api('/api/inspect/privkey', { privateKey: $('inspect-in').value, network: getNetwork() })); }
  catch (e) { toast(e.message, true); }
});
$('btn-inspect-xkey').addEventListener('click', async () => {
  try { renderJson('inspect-output', await api('/api/inspect/xkey', { xkey: $('inspect-in').value })); }
  catch (e) { toast(e.message, true); }
});
$('btn-xkey-convert').addEventListener('click', async () => {
  try { renderJson('xkey-output', await api('/api/convert/xkey', { xkey: $('xkey-in').value, targetPrefix: $('xkey-target').value })); }
  catch (e) { toast(e.message, true); }
});
$('btn-wo-derive').addEventListener('click', async () => {
  try {
    renderJson('xkey-output', await api('/api/watch-only', {
      xpub: $('xkey-in').value,
      count: Number($('wo-count').value),
      change: Number($('wo-change').value),
    }));
  } catch (e) { toast(e.message, true); }
});
$('btn-mnem-validate').addEventListener('click', async () => {
  try {
    renderJson('mnem-output', await api('/api/mnemonic/validate', {
      mnemonic: $('mnem-val-in').value,
      passphrase: $('mnem-val-pass').value,
      includeSeed: true,
      network: getNetwork(),
    }));
  } catch (e) { toast(e.message, true); }
});
$('btn-bip85-derive').addEventListener('click', async () => {
  try {
    const app = $('bip85-app').value;
    const sz = Number($('bip85-size').value);
    renderJson('mnem-output', await api('/api/bip85', {
      mnemonic: $('mnem-val-in').value,
      passphrase: $('mnem-val-pass').value,
      application: app,
      words: sz,
      bytes: sz === 12 ? 16 : sz === 18 ? 24 : 32,
      index: Number($('bip85-index').value),
      network: getNetwork(),
    }));
  } catch (e) { toast(e.message, true); }
});

// --- MULTISIG ---
$('btn-ms-generate').addEventListener('click', async () => {
  try {
    lastMultisigVault = await api('/api/multisig/generate', {
      m: Number($('ms-m').value),
      n: Number($('ms-n').value),
      scriptType: $('ms-type').value,
      network: getNetwork(),
      addressCount: Number($('ms-count').value),
      sortKeys: $('ms-sort').checked,
    });
    renderJson('ms-output', lastMultisigVault);
    $('bk-wallet-in').value = JSON.stringify(lastMultisigVault, null, 2);
    toast(`${lastMultisigVault.quorum} ${lastMultisigVault.scriptType.toUpperCase()} vault generated`);
  } catch (e) { toast(e.message, true); }
});

$('btn-ms-watchonly').addEventListener('click', async () => {
  if (!lastMultisigVault) return toast('Generate a multisig vault first', true);
  const wo = await api('/api/backup/watch-only', { wallet: lastMultisigVault });
  downloadFile(`multisig-watchonly-${lastMultisigVault.quorum}.json`, JSON.stringify(wo, null, 2));
});

$('btn-ms-fromkeys').addEventListener('click', async () => {
  try {
    const keys = $('ms-keys-in').value.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
    renderJson('ms-output', await api('/api/multisig/from-keys', {
      m: Number($('ms-m').value),
      keys,
      scriptType: $('ms-type').value,
      network: getNetwork(),
      count: Number($('ms-count').value),
      sortKeys: $('ms-sort').checked,
    }));
  } catch (e) { toast(e.message, true); }
});

// --- BACKUP / BIP-38 / SHAMIR ---
$('btn-bk-encrypt').addEventListener('click', async () => {
  try {
    toast('Encrypting with scrypt + AES-256-GCM...');
    const wallet = JSON.parse($('bk-wallet-in').value);
    const res = await api('/api/backup/encrypt', {
      wallet,
      password: $('bk-enc-pass').value,
      label: $('bk-label').value,
    });
    lastBackupEnvelope = res.envelope;
    $('bk-env-in').value = JSON.stringify(res.envelope, null, 2);
    renderJson('bk-output', { status: 'Encrypted successfully', passwordStrength: res.passwordStrength, kdf: res.envelope.kdf });
    toast('Vault encrypted (AES-256-GCM + scrypt)');
  } catch (e) { toast(e.message, true); }
});

$('btn-bk-download').addEventListener('click', () => {
  if (!lastBackupEnvelope) return toast('Encrypt a wallet first', true);
  downloadFile(`wallet-${Date.now()}.btcwallet.json`, JSON.stringify(lastBackupEnvelope, null, 2));
});

$('btn-bk-decrypt').addEventListener('click', async () => {
  try {
    const res = await api('/api/backup/decrypt', {
      envelope: $('bk-env-in').value,
      password: $('bk-dec-pass').value,
    });
    renderJson('bk-output', res);
    toast('Backup decrypted & SHA-256 verified');
  } catch (e) { toast(e.message, true); }
});

$('btn-b38-enc').addEventListener('click', async () => {
  try {
    toast('Running scrypt (N=16384, r=8, p=8)...');
    renderJson('b38-output', await api('/api/bip38/encrypt', {
      privateKey: $('b38-key').value,
      passphrase: $('b38-pass').value,
      network: getNetwork(),
    }));
  } catch (e) { toast(e.message, true); }
});

$('btn-b38-dec').addEventListener('click', async () => {
  try {
    toast('Running scrypt (N=16384, r=8, p=8)...');
    renderJson('b38-output', await api('/api/bip38/decrypt', {
      encrypted: $('b38-key').value,
      passphrase: $('b38-pass').value,
      network: getNetwork(),
    }));
  } catch (e) { toast(e.message, true); }
});

$('btn-sss-split').addEventListener('click', async () => {
  try {
    const res = await api('/api/shamir/split', {
      secret: $('sss-secret').value,
      threshold: Number($('sss-m').value),
      totalShares: Number($('sss-n').value),
    });
    $('sss-shares-in').value = res.shares.slice(0, res.threshold).join('\n');
    renderJson('sss-output', res);
  } catch (e) { toast(e.message, true); }
});

$('btn-sss-reconstruct').addEventListener('click', async () => {
  try {
    const shares = $('sss-shares-in').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    renderJson('sss-output', await api('/api/shamir/reconstruct', { shares }));
  } catch (e) { toast(e.message, true); }
});

// --- SIGNING & PSBT ---
$('btn-sig-sign').addEventListener('click', async () => {
  try {
    const scheme = $('sig-scheme').value;
    const res = await api(`/api/sign/${scheme}`, {
      message: $('sig-message').value,
      privateKey: $('sig-privkey').value,
      addressType: $('sig-addr-type').value,
      network: getNetwork(),
    });
    $('sig-value').value = res.signatureBase64 || res.signatureHex || res.signatureCompactHex || '';
    $('sig-target').value = res.address || res.publicKeyXOnlyHex || res.publicKeyCompressedHex || '';
    renderJson('sig-output', res);
  } catch (e) { toast(e.message, true); }
});

$('btn-sig-verify').addEventListener('click', async () => {
  try {
    const scheme = $('sig-scheme').value;
    const res = await api(`/api/verify/${scheme}`, {
      message: $('sig-message').value,
      address: $('sig-target').value,
      pubkey: $('sig-target').value,
      signature: $('sig-value').value,
      network: getNetwork(),
    });
    renderJson('sig-output', res);
    toast(res.valid ? 'Signature is VALID' : 'Signature is INVALID', !res.valid);
  } catch (e) { toast(e.message, true); }
});

$('btn-psbt-inspect').addEventListener('click', async () => {
  try { renderJson('psbt-output', await api('/api/psbt/inspect', { psbt: $('psbt-in').value, network: getNetwork() })); }
  catch (e) { toast(e.message, true); }
});
$('btn-psbt-sign').addEventListener('click', async () => {
  try {
    const res = await api('/api/psbt/sign', { psbt: $('psbt-in').value, privateKey: $('psbt-key').value, network: getNetwork() });
    $('psbt-in').value = res.psbtBase64;
    renderJson('psbt-output', res);
  } catch (e) { toast(e.message, true); }
});
$('btn-psbt-finalize').addEventListener('click', async () => {
  try { renderJson('psbt-output', await api('/api/psbt/finalize', { psbt: $('psbt-in').value, network: getNetwork() })); }
  catch (e) { toast(e.message, true); }
});
$('btn-fee-est').addEventListener('click', async () => {
  try {
    renderJson('fee-output', await api('/api/fee/estimate', {
      inputType: $('fee-in-type').value,
      feeRateSatPerVb: Number($('fee-rate').value),
      inputs: Number($('fee-inputs').value),
      outputs: Number($('fee-outputs').value),
    }));
  } catch (e) { toast(e.message, true); }
});

// --- ALGORITHMS / QR / VANITY ---
$('btn-algo-run').addEventListener('click', async () => {
  try {
    const extra = $('algo-extra').value.trim();
    const res = await api('/api/algorithms/run', {
      algorithm: $('algo-name').value,
      input: $('algo-input').value,
      options: {
        encoding: $('algo-enc').value,
        tag: extra || undefined,
        key: extra || undefined,
        salt: extra || undefined,
        hrp: extra || undefined,
      },
    });
    renderJson('algo-output', res);
  } catch (e) { toast(e.message, true); }
});

$('btn-algo-compare').addEventListener('click', async () => {
  try {
    const meta = await api('/api/meta');
    renderJson('algo-output', meta.algorithms);
  } catch (e) { toast(e.message, true); }
});

$('btn-qr-gen').addEventListener('click', async () => {
  try {
    const res = await api('/api/qr', {
      text: $('qr-text').value,
      isPaymentUri: $('qr-bip21').checked,
      amount: $('qr-amount').value || undefined,
      label: $('qr-label').value || undefined,
      message: $('qr-message').value || undefined,
    });
    const out = $('qr-output');
    clearEl(out);
    const img = mk('img', { src: res.dataUrl, alt: 'Bitcoin QR Code', width: '240', height: '240' });
    out.appendChild(mk('div', { className: 'qr-preview' }, [img]));
    out.appendChild(mk('div', { className: 'mt', text: res.content }));
  } catch (e) { toast(e.message, true); }
});

$('btn-van-check').addEventListener('click', async () => {
  try {
    renderJson('van-output', await api('/api/vanity/validate', {
      pattern: $('van-pattern').value,
      addressType: $('van-type').value,
      matchMode: $('van-mode').value,
    }));
  } catch (e) { toast(e.message, true); }
});

$('btn-van-gen').addEventListener('click', async () => {
  try {
    toast('Searching locally in browser...');
    renderJson('van-output', await api('/api/vanity/generate', {
      pattern: $('van-pattern').value,
      addressType: $('van-type').value,
      matchMode: $('van-mode').value,
      network: getNetwork(),
      maxAttempts: Number($('van-max').value),
    }));
  } catch (e) { toast(e.message, true); }
});

init();
