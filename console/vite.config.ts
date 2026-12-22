import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { tanstackRouter } from "@tanstack/router-plugin/vite";

// The console is served same-origin with the control-plane API. In development
// /api is proxied to the Go server (VITE_API_TARGET, default :18090). The dev
// server listens on loopback; set VITE_HOST=0.0.0.0 to expose it deliberately.
const apiTarget = process.env.VITE_API_TARGET ?? "http://127.0.0.1:18090";

export default defineConfig({
  plugins: [tanstackRouter({ target: "react", autoCodeSplitting: true }), react(), tailwindcss()],
  resolve: { tsconfigPaths: true },
  server: {
    host: process.env.VITE_HOST ?? "127.0.0.1",
    port: 5273,
    strictPort: true,
    proxy: { "/api": { target: apiTarget, changeOrigin: true } },
  },
  build: {
    target: "es2023",
    // Routes load on demand. The entry is what every page needs: React, the router, the query client and the
    // generated API client with the zod schemas that check each response. The limit sits above that so the
    // warning means the entry grew, not that it exists.
    chunkSizeWarningLimit: 1024,
  },
});
