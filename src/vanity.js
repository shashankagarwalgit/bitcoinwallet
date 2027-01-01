import { Worker } from 'node:worker_threads';
import os from 'node:os';
import { getNetwork } from './networks.js';

const BASE58_CHARS = new Set('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz');
const BECH32_CHARS = new Set('qpzry9x8gf2tvdw0s3jn54khce6mua7l');

/**
 * Validate vanity search pattern against the target address alphabet and estimate expected attempts.
 */
export function validateVanityPattern(pattern, addressType = 'p2wpkh', matchMode = 'prefix', caseSensitive = true) {
  const clean = String(pattern || '').trim();
  if (!clean) {
    throw new Error('Vanity pattern cannot be empty');
  }
  const type = String(addressType || 'p2wpkh').toLowerCase();
  const isBech = type === 'p2wpkh' || type === 'p2tr';

  if (isBech) {
    const lower = clean.toLowerCase();
    for (const ch of lower) {
      if (!BECH32_CHARS.has(ch)) {
        throw new Error(`Character "${ch}" is invalid in Bech32/Bech32m addresses (forbidden: 1, b, i, o).`);
      }
    }
    const avgAttempts = Math.pow(32, lower.length);
    return {
      valid: true,
      alphabet: 'bech32 (32 chars, case-insensitive)',
      pattern: lower,
      effectiveCaseSensitive: false,
      expectedAttempts: avgAttempts,
      difficultyLabel: avgAttempts > 1e8 ? 'extreme (may take hours/days)' : avgAttempts > 1e6 ? 'hard (minutes)' : avgAttempts > 1e4 ? 'medium (seconds)' : 'easy (instant)',
    };
  }

  for (const ch of clean) {
    if (!BASE58_CHARS.has(ch)) {
      throw new Error(`Character "${ch}" is invalid in Base58Check addresses (forbidden: 0, O, I, l).`);
    }
  }
  // Rough estimate accounting for case-insensitivity (~34 effective chars vs 58)
  const base = caseSensitive ? 58 : 34;
  const avgAttempts = Math.pow(base, clean.length);
  return {
    valid: true,
    alphabet: 'base58 (58 chars)',
    pattern: clean,
    effectiveCaseSensitive: Boolean(caseSensitive),
    expectedAttempts: avgAttempts,
    difficultyLabel: avgAttempts > 1e8 ? 'extreme (may take hours/days)' : avgAttempts > 1e6 ? 'hard (minutes)' : avgAttempts > 1e4 ? 'medium (seconds)' : 'easy (instant)',
  };
}

/**
 * Generate a vanity Bitcoin address using Node.js worker_threads across CPU cores.
 *
 * @param {object} options
 * @param {string} options.pattern Target prefix/suffix/substring (excluding leading 1/3/bc1q/bc1p)
 * @param {'prefix' | 'suffix' | 'contains'} [options.matchMode='prefix']
 * @param {'p2pkh' | 'p2sh-p2wpkh' | 'p2wpkh' | 'p2tr'} [options.addressType='p2wpkh']
 * @param {string} [options.network='mainnet']
 * @param {boolean} [options.caseSensitive=false]
 * @param {number} [options.threads] Defaults to min(max(cpus-1, 1), 4)
 * @param {number} [options.maxAttempts=500000] Safety cap
 * @param {(stats: { attempts: number, rate: number, elapsedMs: number }) => void} [options.onProgress]
 */
export function generateVanityAddress(options = {}) {
  const addressType = String(options.addressType || 'p2wpkh').toLowerCase();
  const matchMode = String(options.matchMode || 'prefix').toLowerCase();
  const networkName = getNetwork(options.network || 'mainnet').name;
  const validation = validateVanityPattern(
    options.pattern,
    addressType,
    matchMode,
    Boolean(options.caseSensitive),
  );

  const threads = Math.max(1, Number(options.threads || Math.min(Math.max(os.cpus().length - 1, 1), 4)));
  const maxAttempts = options.maxAttempts !== undefined ? Number(options.maxAttempts) : 500000;
  const maxAttemptsPerWorker = maxAttempts > 0 ? Math.ceil(maxAttempts / threads) : 0;
  const workerUrl = new URL('./vanity-worker.js', import.meta.url);
  const start = Date.now();

  return new Promise((resolve, reject) => {
    const workers = [];
    let totalAttempts = 0;
    let doneCount = 0;
    let settled = false;

    const cleanup = () => {
      for (const w of workers) {
        w.terminate().catch(() => {});
      }
    };

    for (let i = 0; i < threads; i++) {
      const worker = new Worker(workerUrl, {
        workerData: {
          target: validation.pattern,
          matchMode,
          addressType,
          networkName,
          caseSensitive: validation.effectiveCaseSensitive,
          reportInterval: 500,
          maxAttemptsPerWorker,
        },
      });
      workers.push(worker);

      worker.on('message', (msg) => {
        if (settled) return;
        if (msg.type === 'progress') {
          totalAttempts += msg.delta;
          const elapsedMs = Math.max(Date.now() - start, 1);
          options.onProgress?.({
            attempts: totalAttempts,
            rate: Math.round((totalAttempts / elapsedMs) * 1000),
            elapsedMs,
          });
        } else if (msg.type === 'found') {
          settled = true;
          const elapsedMs = Math.max(Date.now() - start, 1);
          const finalAttempts = Math.max(totalAttempts + msg.attempts, msg.attempts);
          cleanup();
          resolve({
            found: true,
            address: msg.address,
            addressType: msg.addressType,
            network: msg.network,
            pattern: validation.pattern,
            matchMode,
            privateKeyHex: msg.privateKeyHex,
            wif: msg.wif,
            publicKeyHex: msg.publicKeyHex,
            attempts: finalAttempts,
            elapsedMs,
            ratePerSec: Math.round((finalAttempts / elapsedMs) * 1000),
            threads,
            expectedAttempts: validation.expectedAttempts,
          });
        } else if (msg.type === 'done') {
          totalAttempts += msg.delta;
          doneCount++;
          if (doneCount === threads) {
            settled = true;
            const elapsedMs = Math.max(Date.now() - start, 1);
            resolve({
              found: false,
              pattern: validation.pattern,
              matchMode,
              addressType,
              network: networkName,
              attempts: totalAttempts,
              elapsedMs,
              ratePerSec: Math.round((totalAttempts / elapsedMs) * 1000),
              threads,
              expectedAttempts: validation.expectedAttempts,
            });
          }
        }
      });

      worker.on('error', (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      });
    }
  });
}
