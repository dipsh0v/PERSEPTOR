import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

const backend = process.env.BACKEND_URL ?? 'http://localhost:5000';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    proxy: {
      '/api': {
        target: backend,
        changeOrigin: true,
        // Analyses stream for several minutes.
        timeout: 600_000,
        proxyTimeout: 600_000,
        configure: (proxy) => {
          proxy.on('proxyRes', (proxyRes, req) => {
            // Let Server-Sent Events through as they arrive.
            if (req.url?.includes('/stream')) {
              proxyRes.headers['cache-control'] = 'no-cache';
              proxyRes.headers['x-accel-buffering'] = 'no';
              delete proxyRes.headers['content-length'];
            }
          });
          proxy.on('error', (err, _req, res) => {
            console.error('[proxy]', err.message);
            if ('writeHead' in res && !res.headersSent) {
              res.writeHead(502, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'Backend connection failed. Is the server running?' }));
            }
          });
        },
      },
    },
  },
  preview: { port: 3000 },
  // Docker and nginx serve the build/ folder.
  build: { outDir: 'build' },
  test: { environment: 'node' },
});
