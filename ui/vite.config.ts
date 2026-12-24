import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    rollupOptions: {
      // The 404 page loads the shared background by this fixed name.
      input: { index: "index.html", "oops-bg": "src/oops-bg.tsx" },
      output: { entryFileNames: (chunk) => (chunk.name === "oops-bg" ? "oops-bg.js" : "assets/[name]-[hash].js") },
    },
  },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8787",
    },
  },
});
