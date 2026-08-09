// MV3 manifest, consumed by @crxjs/vite-plugin.
// HMR paths point at source; crxjs rewrites them to built bundles.
import { defineDynamicResource } from '@crxjs/vite-plugin';

export default {
  manifest_version: 3,
  name: 'PassDav',
  version: '0.2.5',
  description: 'WebDAV-backed KeePass password manager (using a standards-compliant WebDAV server).',
  minimum_chrome_version: '110',
  // Required for the packaged Argon2 WebAssembly module. This enables WASM
  // compilation only; ordinary eval/new Function remain blocked by MV3.
  content_security_policy: {
    extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self';",
  },
  permissions: ['storage', 'alarms', 'activeTab', 'scripting', 'favicon'],
  // Match KeePassXC-Browser's page model: field detection is available as soon
  // as an HTTP(S) page loads. Secrets remain behind service-worker validation.
  host_permissions: ['https://*/*', 'http://*/*'],
  content_scripts: [{
    matches: ['https://*/*', 'http://*/*'],
    // JavaScript is added to dist/manifest.json by scripts/build-content.mjs.
    // Keeping it out of CRXJS avoids its dynamic-import loader, which can fail
    // silently in page content-script contexts.
    css: ['src/content/content.css'],
    run_at: 'document_idle',
    all_frames: true,
    match_about_blank: true,
  }],
  background: {
    service_worker: 'src/background/service-worker.js',
    type: 'module',
  },
  action: {
    default_popup: 'src/popup/popup.html',
    default_title: 'PassDav',
  },
  options_ui: {
    page: 'src/options/options.html',
    open_in_tab: true,
  },
  web_accessible_resources: [
    defineDynamicResource({
      matches: ['http://*/*', 'https://*/*'],
      use_dynamic_url: true,
    }),
  ],
  icons: {
    16: 'icons/16.png',
    48: 'icons/48.png',
    128: 'icons/128.png',
  },
};
