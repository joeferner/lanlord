import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// In development the backend runs separately (`cargo run`); Vite proxies the
// API to it. Override the target with NETSCAN_BACKEND=http://host:port.
const backend = process.env.NETSCAN_BACKEND ?? "http://localhost:8686";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "src") },
  },
  // One bundle (~190 kB gzipped) served from the netscan binary on the LAN;
  // splitting it is not worth the extra round trips.
  build: { chunkSizeWarningLimit: 1000 },
  server: {
    proxy: {
      "/api": backend,
      "/healthz": backend,
      "/readyz": backend,
    },
  },
});
