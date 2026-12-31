import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import tailwindcss from '@tailwindcss/vite';
import { resolve } from 'node:path';
import { execSync } from 'node:child_process';

// Build id for /version.json: the commit plus the build time, so every deploy is a new version.
function buildId() {
  let rev = 'unknown';
  try {
    rev = execSync('git rev-parse --short HEAD', { cwd: import.meta.dirname }).toString().trim();
  } catch {}
  return `${rev}-${Date.now()}`;
}

const versionFile = {
  name: 'fleet-version',
  generateBundle() {
    this.emitFile({ type: 'asset', fileName: 'version.json', source: JSON.stringify({ build: buildId() }) });
  },
};

export default defineConfig({
  plugins: [vue(), tailwindcss(), versionFile],
  define: { __FLEET_UI_VERSION__: JSON.stringify(process.env.FLEET_UI_VERSION || 'dev') }, // shown in the footer
  build: {
    target: 'es2022',
    rollupOptions: {
      input: {
        index: resolve(import.meta.dirname, 'index.html'),
        screen: resolve(import.meta.dirname, 'screen.html'),
        terminals: resolve(import.meta.dirname, 'terminals.html'),
        join: resolve(import.meta.dirname, 'join.html'),
        'term-version': resolve(import.meta.dirname, 'src/term-version.js'),
        'term-clipboard': resolve(import.meta.dirname, 'src/term-clipboard.js'),
        'term-mobile': resolve(import.meta.dirname, 'src/term-mobile.js'),
      },
      output: {
        // term.html is a static page, so its modules need fixed names.
        entryFileNames: chunk => (chunk.name.startsWith('term-') ? `static/${chunk.name}.js` : 'assets/[name]-[hash].js'),
      },
    },
  },
  test: {
    environment: 'jsdom',
  },
});
