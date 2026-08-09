import { defineConfig } from 'vite';
import { crx } from '@crxjs/vite-plugin';
import manifest from './manifest.config.js';

// kdbxweb references node's "crypto" module as a fallback; in the browser/SW we
// use Web Crypto via globalThis.crypto. Stub it so the import resolves to the
// global rather than failing at runtime.
const stubCrypto = {
  name: 'stub-crypto',
  enforce: 'pre',
  resolveId(id) {
    if (id === 'crypto' || id === 'node:crypto') return '\0stub:crypto';
    if (id === 'path' || id === 'fs') return '\0stub:node-' + id;
  },
  load(id) {
    if (id === '\0stub:crypto') return 'export default crypto; export const webcrypto = crypto;';
    if (id === '\0stub:node-path') return 'export default {}';
    if (id === '\0stub:node-fs') return 'export default {}';
  },
};

export default defineConfig({
  plugins: [stubCrypto, crx({ manifest })],
  build: {
    target: 'es2022',
    // Chrome extension pages already run native ES modules. Vite's preload
    // links/polyfill can cross extension worlds and produce noisy
    // "cross-world extension resource mismatch" diagnostics.
    modulePreload: false,
    rollupOptions: {
      input: {
        editor: 'src/editor/editor.html',
      },
    },
    // Do not ship source maps in a password-manager extension. They are not
    // needed at runtime and dynamic content-script maps would otherwise become
    // web-accessible resources.
    sourcemap: false,
  },
  server: {
    port: 5174,
    strictPort: true,
    hmr: { port: 5174 },
  },
});
