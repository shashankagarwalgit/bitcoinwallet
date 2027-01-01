import {
  entropyToMnemonic,
  mnemonicToEntropy,
  mnemonicToSeedSync,
  validateMnemonic as scureValidateMnemonic,
} from '@scure/bip39';
import { wordlist as english } from '@scure/bip39/wordlists/english.js';
import { wordlist as spanish } from '@scure/bip39/wordlists/spanish.js';
import { wordlist as french } from '@scure/bip39/wordlists/french.js';
import { wordlist as italian } from '@scure/bip39/wordlists/italian.js';
import { wordlist as japanese } from '@scure/bip39/wordlists/japanese.js';
import { wordlist as korean } from '@scure/bip39/wordlists/korean.js';
import { wordlist as czech } from '@scure/bip39/wordlists/czech.js';
import { wordlist as portuguese } from '@scure/bip39/wordlists/portuguese.js';
import { wordlist as simplifiedChinese } from '@scure/bip39/wordlists/simplified-chinese.js';
import { wordlist as traditionalChinese } from '@scure/bip39/wordlists/traditional-chinese.js';
import { sha256 } from './algorithms.js';
import { secureRandomBytes, entropyFromPhysicalInput } from './security-core.js';
import { bytesToHex, hexToBytes, bytesToBinary } from './utils.js';

export const WORDLISTS = {
  english,
  spanish,
  french,
  italian,
  japanese,
  korean,
  czech,
  portuguese,
  'simplified-chinese': simplifiedChinese,
  'traditional-chinese': traditionalChinese,
};

const WORD_COUNT_TO_STRENGTH = {
  12: 128,
  15: 160,
  18: 192,
  21: 224,
  24: 256,
};

/**
 * List supported BIP-39 languages.
 */
export function listLanguages() {
  return Object.keys(WORDLISTS);
}

/**
 * Resolve BIP-39 wordlist by language name.
 * @param {string} [language='english']
 * @returns {string[]}
 */
export function getWordlist(language = 'english') {
  const key = String(language || 'english').toLowerCase().trim().replace(/_/g, '-');
  const alias = key === 'en' ? 'english'
    : key === 'es' ? 'spanish'
    : key === 'fr' ? 'french'
    : key === 'it' ? 'italian'
    : key === 'ja' || key === 'jp' ? 'japanese'
    : key === 'ko' || key === 'kr' ? 'korean'
    : key === 'cs' ? 'czech'
    : key === 'pt' ? 'portuguese'
    : key === 'zh-cn' || key === 'chinese' || key === 'zh' ? 'simplified-chinese'
    : key === 'zh-tw' ? 'traditional-chinese'
    : key;
  const list = WORDLISTS[alias];
  if (!list) {
    throw new Error(`Unsupported BIP-39 language "${language}". Supported: ${listLanguages().join(', ')}`);
  }
  return list;
}

/**
 * Normalize a mnemonic string according to BIP-39 (NFKD, single ASCII space for Latin/CJK join).
 * @param {string} mnemonic
 * @returns {string}
 */
export function normalizeMnemonic(mnemonic) {
  return String(mnemonic || '')
    .normalize('NFKD')
    .trim()
    .split(/[\s\u3000]+/)
    .filter(Boolean)
    .join(' ');
}

/**
 * Generate a BIP-39 mnemonic phrase.
 * Supports 12, 15, 18, 21, or 24 words across all 10 official BIP-39 languages.
 *
 * @param {object} [options]
 * @param {number} [options.words=24] 12 | 15 | 18 | 21 | 24
 * @param {number} [options.strength] Optional entropy bits (128/160/192/224/256)
 * @param {string} [options.language='english']
 * @param {string} [options.extraEntropy] Optional extra entropy mixed with OS CSPRNG
 * @param {string} [options.physicalInput] Optional raw dice/coin/hex entropy (deterministic!)
 * @param {'dice' | 'coin' | 'hex'} [options.physicalMode='dice']
 */
export function generateMnemonicPhrase(options = {}) {
  const language = options.language || 'english';
  const wordlist = getWordlist(language);
  const strength = options.strength
    ? Number(options.strength)
    : WORD_COUNT_TO_STRENGTH[Number(options.words || 24)];

  if (![128, 160, 192, 224, 256].includes(strength)) {
    throw new Error('Mnemonic word count must be 12, 15, 18, 21, or 24 (128-256 bits entropy)');
  }

  const byteLen = strength / 8;
  let entropy;
  let source = 'os-csprng';
  let entropyWarning = null;
  let physicalStats = null;

  if (options.physicalInput) {
    const res = entropyFromPhysicalInput(options.physicalInput, options.physicalMode || 'dice', byteLen);
    entropy = res.entropy;
    entropyWarning = res.warning;
    source = `physical-${options.physicalMode || 'dice'}`;
    physicalStats = { sourceBits: res.sourceBits, rollsUsed: res.rollsUsed };
  } else {
    entropy = secureRandomBytes(byteLen, options.extraEntropy);
    if (options.extraEntropy) source = 'os-csprng+user-mix';
  }

  const mnemonic = entropyToMnemonic(entropy, wordlist);
  const words = mnemonic.split(' ');
  const checksumBits = strength / 32;
  const entropyHash = sha256(entropy);
  const checksumBinary = bytesToBinary(entropyHash).slice(0, checksumBits);

  return {
    mnemonic,
    words,
    wordCount: words.length,
    strengthBits: strength,
    checksumBits,
    checksumBinary,
    entropyHex: bytesToHex(entropy),
    language: Object.entries(WORDLISTS).find(([, w]) => w === wordlist)?.[0] || language,
    source,
    ...(physicalStats ? { physicalStats } : {}),
    ...(entropyWarning ? { warning: entropyWarning } : {}),
  };
}

/**
 * Convert raw hex entropy directly to a BIP-39 mnemonic.
 * @param {string | Uint8Array} entropyInput
 * @param {string} [language='english']
 */
export function entropyHexToMnemonic(entropyInput, language = 'english') {
  const entropy = typeof entropyInput === 'string' ? hexToBytes(entropyInput) : entropyInput;
  if (![16, 20, 24, 28, 32].includes(entropy.length)) {
    throw new Error('Entropy must be 16, 20, 24, 28, or 32 bytes (128, 160, 192, 224, or 256 bits)');
  }
  const wordlist = getWordlist(language);
  const mnemonic = entropyToMnemonic(entropy, wordlist);
  return {
    mnemonic,
    words: mnemonic.split(' '),
    wordCount: entropy.length * 3 / 4,
    strengthBits: entropy.length * 8,
    entropyHex: bytesToHex(entropy),
    language,
  };
}

/**
 * Compute Levenshtein edit distance for typo suggestions.
 */
function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
  }
  return dp[a.length][b.length];
}

function suggestWords(badWord, wordlist, max = 3) {
  return wordlist
    .map((word) => ({ word, dist: levenshtein(badWord, word) }))
    .sort((a, b) => a.dist - b.dist || a.word.localeCompare(b.word))
    .slice(0, max)
    .map((x) => x.word);
}

/**
 * Auto-detect matching BIP-39 language or validate against a specified language with detailed diagnostics.
 * @param {string} mnemonic
 * @param {string} [language='auto']
 */
export function validateMnemonicDetailed(mnemonic, language = 'auto') {
  const normalized = normalizeMnemonic(mnemonic);
  const words = normalized ? normalized.split(' ') : [];
  const validCount = [12, 15, 18, 21, 24].includes(words.length);

  if (language && language !== 'auto') {
    const wordlist = getWordlist(language);
    const wordSet = new Set(wordlist);
    const invalidWords = [];
    words.forEach((w, index) => {
      if (!wordSet.has(w)) {
        invalidWords.push({ index: index + 1, word: w, suggestions: suggestWords(w, wordlist) });
      }
    });
    const valid = validCount && invalidWords.length === 0 && scureValidateMnemonic(normalized, wordlist);
    let entropyHex = null;
    if (valid) {
      entropyHex = bytesToHex(mnemonicToEntropy(normalized, wordlist));
    }
    return {
      valid,
      language,
      wordCount: words.length,
      validWordCount: validCount,
      checksumValid: valid,
      invalidWords,
      entropyHex,
      strengthBits: valid ? (words.length / 3) * 32 : null,
      normalized,
    };
  }

  // Try all languages
  for (const [langName, wordlist] of Object.entries(WORDLISTS)) {
    if (validCount && scureValidateMnemonic(normalized, wordlist)) {
      return {
        valid: true,
        language: langName,
        wordCount: words.length,
        validWordCount: true,
        checksumValid: true,
        invalidWords: [],
        entropyHex: bytesToHex(mnemonicToEntropy(normalized, wordlist)),
        strengthBits: (words.length / 3) * 32,
        normalized,
      };
    }
  }

  // Fall back to English diagnostics if auto-detect failed
  return validateMnemonicDetailed(normalized, 'english');
}

/**
 * Convert a valid BIP-39 mnemonic + optional passphrase into a 512-bit (64-byte) seed.
 * @param {string} mnemonic
 * @param {string} [passphrase='']
 * @param {string} [language='auto']
 * @returns {{ seed: Uint8Array, seedHex: string, language: string, entropyHex: string, hasPassphrase: boolean }}
 */
export function mnemonicToSeedData(mnemonic, passphrase = '', language = 'auto') {
  const info = validateMnemonicDetailed(mnemonic, language);
  if (!info.valid) {
    const reason = !info.validWordCount
      ? `Invalid word count (${info.wordCount}). Must be 12, 15, 18, 21, or 24.`
      : info.invalidWords.length > 0
        ? `Invalid BIP-39 words: ${info.invalidWords.map((w) => `#${w.index} "${w.word}"`).join(', ')}`
        : 'Invalid BIP-39 checksum.';
    throw new Error(`Invalid mnemonic: ${reason}`);
  }
  const normalizedPassphrase = String(passphrase || '').normalize('NFKD');
  const seed = mnemonicToSeedSync(info.normalized, normalizedPassphrase);
  return {
    seed,
    seedHex: bytesToHex(seed),
    language: info.language,
    wordCount: info.wordCount,
    entropyHex: info.entropyHex,
    hasPassphrase: normalizedPassphrase.length > 0,
  };
}
