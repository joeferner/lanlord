import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// In development the backend runs separately (`cargo run`); Vite proxies the
// API to it. Override the target with LANLORD_BACKEND=http://host:port.
const backend = process.env.LANLORD_BACKEND ?? "http://localhost:8686";

export default defineConfig(({ command }) => ({
  // Built with relative URLs: the server adds a <base href> to index.html for
  // its base_path (serving under a path prefix), and they resolve against it.
  base: command === "build" ? "./" : "/",
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "src") },
  },
  // One bundle (~190 kB gzipped) served from the lanlord binary on the LAN;
  // splitting it is not worth the extra round trips.
  build: { chunkSizeWarningLimit: 1000 },
  server: {
    proxy: {
      "/api": backend,
      "/auth": backend,
      "/healthz": backend,
      "/readyz": backend,
    },
  },
}));
