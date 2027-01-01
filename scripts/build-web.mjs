import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const OUT_DIR = path.join(ROOT, 'docs');

fs.rmSync(OUT_DIR, { recursive: true, force: true });
fs.mkdirSync(OUT_DIR, { recursive: true });

// Bundle public/app.js (+ src/browser.js + public/wiki-data.js) into a single static browser bundle
const result = await esbuild.build({
  entryPoints: [path.join(PUBLIC_DIR, 'app.js')],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: ['es2022'],
  minify: true,
  sourcemap: false,
  outfile: path.join(OUT_DIR, 'app.bundle.js'),
  metafile: true,
  define: {
    global: 'globalThis',
    'process.env.NODE_ENV': '"production"',
    'process.env.NO_COLOR': '"1"',
  },
  inject: [path.join(__dirname, 'buffer-shim.js')],
  logLevel: 'info',
});

// Copy CSS
fs.copyFileSync(path.join(PUBLIC_DIR, 'styles.css'), path.join(OUT_DIR, 'styles.css'));

// Write static GitHub-Pages-ready index.html (strict CSP, zero external requests, bundled app.bundle.js)
const rawHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
const staticHtml = rawHtml
  .replace('content="__SESSION_TOKEN__"', 'content="client-only-static"')
  .replace('<script type="module" src="/app.js"></script>', '<script type="module" src="./app.bundle.js"></script>')
  .replace('href="/styles.css"', 'href="./styles.css"')
  .replace(
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<meta name="viewport" content="width=device-width, initial-scale=1">\n  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'self';">`,
  );
fs.writeFileSync(path.join(OUT_DIR, 'index.html'), staticHtml, 'utf8');

// Disable Jekyll processing on GitHub Pages so files serve verbatim
fs.writeFileSync(path.join(OUT_DIR, '.nojekyll'), '', 'utf8');

const bundleBytes = fs.statSync(path.join(OUT_DIR, 'app.bundle.js')).size;
console.log(`Built static GitHub Pages site in docs/ (${(bundleBytes / 1024).toFixed(1)} KB app.bundle.js, inputs: ${Object.keys(result.metafile.inputs).length})`);
