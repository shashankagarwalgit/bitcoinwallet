import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WIKI_CATEGORIES, WIKI_SECTIONS } from '../public/wiki-data.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WIKI_DIR = path.resolve(__dirname, '../wiki');

fs.rmSync(WIKI_DIR, { recursive: true, force: true });
fs.mkdirSync(WIKI_DIR, { recursive: true });

function renderSectionMd(sec) {
  const lines = [`## ${sec.title}`, ''];
  if (sec.summary) lines.push(`*${sec.summary}*`, '');
  for (const p of sec.paragraphs || []) {
    lines.push(p, '');
  }
  if (sec.bullets?.length) {
    for (const b of sec.bullets) lines.push(`- ${b}`);
    lines.push('');
  }
  if (sec.table) {
    lines.push('| ' + sec.table.headers.join(' | ') + ' |');
    lines.push('| ' + sec.table.headers.map(() => '---').join(' | ') + ' |');
    for (const row of sec.table.rows) {
      lines.push('| ' + row.map((cell) => String(cell).replace(/\|/g, '\\|')).join(' | ') + ' |');
    }
    lines.push('');
  }
  if (sec.code) {
    const lang = sec.code.trim().startsWith('#') ? 'bash' : 'js';
    lines.push('```' + lang, sec.code, '```', '');
  }
  return lines.join('\n');
}

const catToFile = {
  overview: 'Electrum-and-Future-Proofing.md',
  keys: 'Key-Formats.md',
  addresses: 'Address-Types.md',
  seeds: 'Electrum-and-BIP39-Seeds.md',
  api: 'API-Reference.md',
  multisig: 'Multisig-PSBT-and-Signing.md',
  backup: 'Backups-BIP38-and-Shamir.md',
  algorithms: 'Algorithms-and-Curves.md',
  cli: 'CLI-Reference.md',
  vectors: 'Security-and-Test-Vectors.md',
};

const homeLines = [
  '# BTC Wallet Lab — Complete Wiki & Reference',
  '',
  'Comprehensive documentation for every module, function, key format, address type, Electrum v2+ versioned seed, BIP-39 phrase, output descriptor, CLI command, security model, and verified test vector.',
  '',
  '## Table of Contents',
  '',
];

for (const cat of WIKI_CATEGORIES) {
  const filename = catToFile[cat.id];
  const secs = WIKI_SECTIONS.filter((s) => s.category === cat.id);
  const content = [`# ${cat.label}`, '', `[← Back to Wiki Home](./Home.md)`, '', ...secs.map(renderSectionMd)].join('\n');
  fs.writeFileSync(path.join(WIKI_DIR, filename), content, 'utf8');
  homeLines.push(`- [${cat.label}](./${filename})`);
}

homeLines.push(
  '',
  '## Live Web App',
  '',
  'Open the client-side web app (zero upload, 100% browser execution) via GitHub Pages once enabled in repository settings:',
  '',
  '`https://shashankagarwalgit.github.io/bitcoinwallet/`',
  '',
);

fs.writeFileSync(path.join(WIKI_DIR, 'Home.md'), homeLines.join('\n'), 'utf8');
console.log(`Generated ${WIKI_CATEGORIES.length + 1} Markdown wiki pages in wiki/`);
