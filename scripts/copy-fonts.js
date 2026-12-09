'use strict';

// Copies the two typefaces from npm into public/fonts, so the site serves them
// itself: no request to a third-party font CDN, and a stricter
// Content-Security-Policy. Runs automatically with `npm run build`.

const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const out = path.join(root, 'public', 'fonts');
const files = [
  ['@fontsource-variable/archivo', 'archivo-latin-wdth-normal.woff2', 'archivo-var.woff2'],
  ['@fontsource/ibm-plex-mono', 'ibm-plex-mono-latin-400-normal.woff2', 'plex-mono-400.woff2'],
  ['@fontsource/ibm-plex-mono', 'ibm-plex-mono-latin-500-normal.woff2', 'plex-mono-500.woff2'],
];

fs.mkdirSync(out, { recursive: true });
for (const [pkg, file, target] of files) {
  const from = path.join(root, 'node_modules', pkg, 'files', file);
  if (!fs.existsSync(from)) {
    console.error(`Missing ${pkg}. Run "npm install" first.`);
    process.exit(1);
  }
  fs.copyFileSync(from, path.join(out, target));
}
console.log('Fonts copied to public/fonts');
