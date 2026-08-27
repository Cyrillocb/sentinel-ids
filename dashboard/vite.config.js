import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Le build est servi par le manager FastAPI (dossier dashboard/dist).
export default defineConfig({
  plugins: [react()],
  server: {
    host: true,           // accessible depuis les autres VM du LAN
    port: 5173,
    proxy: {              // en dev : proxy vers le manager
      '/api': 'http://192.168.56.10:8000',
      '/ws': { target: 'ws://192.168.56.10:8000', ws: true },
    },
  },
  build: { outDir: 'dist' },
})
