import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Appendix C.3: Same-origin /api proxy to local Spring Boot backend (port 8080)
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
});
