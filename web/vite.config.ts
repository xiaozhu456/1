import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  server: {
    port: 5174,
    proxy: {
      '/api': {
        target: 'http://192.168.8.134:8080',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: '../deploy/frontend-dist',
    emptyOutDir: true,
  },
})
