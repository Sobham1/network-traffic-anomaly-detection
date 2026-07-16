import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      // Forward all /api/* calls to Flask so no CORS issues
      "/api": "http://localhost:5000",
    },
  },
});
