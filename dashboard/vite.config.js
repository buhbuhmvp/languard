import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard talks to the Flask API on 8551. A proxy keeps the browser same-origin in dev,
// so the API does not need permissive CORS.
export default defineConfig({
  plugins: [react()],
  server: {
    // Bind IPv4 explicitly. Vite defaults to localhost, which on this machine resolves to
    // [::1] only - so http://127.0.0.1:8552 refuses the connection while the server looks
    // perfectly healthy in its own log.
    host: "127.0.0.1",
    port: 8552,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8551",
        changeOrigin: true,
      },
    },
  },
});
