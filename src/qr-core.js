import QRCode from 'qrcode';

/**
 * Build a BIP-21 Bitcoin payment URI (e.g., bitcoin:bc1q...?amount=0.05&label=Coffee).
 * Isomorphic: works in Node.js and browsers.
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
 */
export async function generateQrDataUrl(text, options = {}) {
  return QRCode.toDataURL(String(text), {
    width: options.width ?? 280,
    margin: options.margin ?? 2,
    errorCorrectionLevel: 'M',
  });
}
