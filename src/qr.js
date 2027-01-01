import QRCode from 'qrcode';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Build a BIP-21 Bitcoin payment URI (e.g., bitcoin:bc1q...?amount=0.05&label=Coffee).
 * @param {string} address
 * @param {{ amount?: number | string, label?: string, message?: string }} [options]
 */
export function buildBip21Uri(address, options = {}) {
  const cleanAddr = String(address || '').trim();
  if (!cleanAddr) throw new Error('Address is required for BIP-21 URI');
  const params = new URLSearchParams();
  if (options.amount !== undefined && options.amount !== null && options.amount !== '') {
    const amt = Number(options.amount);
    if (!Number.isFinite(amt) || amt <= 0) {
      throw new Error('BIP-21 amount must be a positive BTC number');
    }
    params.set('amount', String(options.amount).trim());
  }
  if (options.label) params.set('label', String(options.label));
  if (options.message) params.set('message', String(options.message));
  const qs = params.toString();
  return qs ? `bitcoin:${cleanAddr}?${qs}` : `bitcoin:${cleanAddr}`;
}

/**
 * Generate an inline SVG QR code string (ideal for offline HTML/paper wallets & Web UI).
 * @param {string} text
 * @param {{ margin?: number, width?: number, errorCorrectionLevel?: 'L'|'M'|'Q'|'H' }} [options]
 */
export async function generateQrSvg(text, options = {}) {
  return QRCode.toString(String(text), {
    type: 'svg',
    margin: options.margin ?? 1,
    width: options.width ?? 220,
    errorCorrectionLevel: options.errorCorrectionLevel || 'M',
    color: { dark: '#111827', light: '#ffffff' },
  });
}

/**
 * Generate a terminal-printable Unicode QR code string.
 * @param {string} text
 * @param {{ small?: boolean }} [options]
 */
export async function generateQrTerminal(text, options = {}) {
  return QRCode.toString(String(text), {
    type: 'terminal',
    small: options.small !== false,
    errorCorrectionLevel: 'M',
  });
}

/**
 * Generate a PNG Data URL (data:image/png;base64,...).
 * @param {string} text
 * @param {{ width?: number, margin?: number }} [options]
 */
export async function generateQrDataUrl(text, options = {}) {
  return QRCode.toDataURL(String(text), {
    width: options.width ?? 280,
    margin: options.margin ?? 2,
    errorCorrectionLevel: 'M',
  });
}

/**
 * Save a QR code directly to a PNG or SVG file.
 * @param {string} text
 * @param {string} outPath
 * @param {{ width?: number, margin?: number }} [options]
 */
export async function saveQrToFile(text, outPath, options = {}) {
  const resolved = path.resolve(outPath);
  const dir = path.dirname(resolved);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  if (resolved.toLowerCase().endsWith('.svg')) {
    const svg = await generateQrSvg(text, options);
    fs.writeFileSync(resolved, svg, 'utf8');
  } else {
    await QRCode.toFile(resolved, String(text), {
      width: options.width ?? 360,
      margin: options.margin ?? 2,
      errorCorrectionLevel: 'M',
    });
  }
  return resolved;
}
