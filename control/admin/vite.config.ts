import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// 构建产物由控制面在 /admin/ 下同源托管；API 一律走同源 /api/v1。
export default defineConfig({
  base: '/admin/',
  plugins: [react()],
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    sourcemap: false,
    target: 'es2020',
  },
})
