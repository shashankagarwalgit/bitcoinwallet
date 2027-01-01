import QRCode from 'qrcode';
import fs from 'node:fs';
import path from 'node:path';
import { generateQrSvg } from './qr-core.js';

export * from './qr-core.js';

/**
 * Save a QR code directly to a PNG or SVG file (Node.js only).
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
