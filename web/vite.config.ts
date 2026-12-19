/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The login app is served by katra under /login/. In development, run katra
// on :8080 with server.public_url http://localhost:5173 and use this server:
// it proxies the API so pages, cookies and WebAuthn share one origin.
export default defineConfig({
  base: "/login/",
  plugins: [react()],
  html: {
    // katra replaces this with a fresh nonce on every response (see
    // internal/login/pages.go), matching its Content-Security-Policy.
    cspNonce: "KATRA_CSP_NONCE",
  },
  build: {
    outDir: "dist",
    // Keep dist/.gitkeep (Go embeds dist/, which must exist); the build
    // script removes the previous build first.
    emptyOutDir: false,
    assetsDir: "assets",
    sourcemap: false,
  },
  test: {
    // Unit tests only; e2e/ and conformance/*.spec.ts are Playwright's.
    include: ["src/**/*.test.ts", "conformance/**/*.test.ts"],
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/login/api": "http://localhost:8080" },
  },
});
