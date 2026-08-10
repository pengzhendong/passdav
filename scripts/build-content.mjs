import { build } from 'esbuild';
import { copyFile, readFile, readdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const outputFile = 'passdav-content.js';
const outputPath = resolve('dist', outputFile);
const manifestPath = resolve('dist', 'manifest.json');

await Promise.all([
  copyFile(resolve('LICENSE'), resolve('dist', 'LICENSE')),
  copyFile(resolve('THIRD_PARTY_NOTICES.md'), resolve('dist', 'THIRD_PARTY_NOTICES.md')),
]);

await build({
  entryPoints: [resolve('src/content/content.js')],
  outfile: outputPath,
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: ['chrome110'],
  minify: true,
  legalComments: 'none',
  sourcemap: false,
});

const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
if (!Array.isArray(manifest.content_scripts) || manifest.content_scripts.length !== 1) {
  throw new Error('Expected exactly one PassDav content script declaration');
}

manifest.content_scripts[0].js = [outputFile];
await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

const bundle = await readFile(outputPath, 'utf8');
if (/\bimport\s*\(/.test(bundle) || /\bexport\s+/.test(bundle)) {
  throw new Error('PassDav content script must be a self-contained classic script');
}

for (const htmlFile of [
  'src/popup/popup.html',
  'src/options/options.html',
  'src/editor/editor.html',
]) {
  const html = await readFile(resolve('dist', htmlFile), 'utf8');
  if (/rel=["']modulepreload["']/i.test(html)) {
    throw new Error(`${htmlFile} must not preload modules across extension worlds`);
  }
}

const assetNames = await readdir(resolve('dist', 'assets'));
if (assetNames.some((name) => name.startsWith('modulepreload-polyfill-'))) {
  throw new Error('Vite modulepreload polyfill must not be shipped in PassDav');
}
