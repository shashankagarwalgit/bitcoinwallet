import fs from 'node:fs';
import path from 'node:path';

export * from './security-core.js';

/**
 * Safely write a file in Node.js with restrictive permissions (0600 on POSIX) and overwrite guard.
 * @param {string} filePath
 * @param {string | Uint8Array} content
 * @param {{ force?: boolean }} [options]
 */
export function writeSecretFile(filePath, content, options = {}) {
  const resolved = path.resolve(filePath);
  if (fs.existsSync(resolved) && !options.force) {
    throw new Error(`Refusing to overwrite existing file: ${resolved} (pass force/overwrite flag to replace)`);
  }
  const dir = path.dirname(resolved);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.writeFileSync(resolved, content, { mode: 0o600 });
  return resolved;
}
