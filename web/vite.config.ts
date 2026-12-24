/// <reference types="vitest/config" />
import { resolve } from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Two apps, one project: the login app (the default) and the console
// (--mode console), each built from src/<app>/index.html into dist/<app>/
// and served by katra under /<app>/. They share src/ui and src/messages.ts.
//
// In development, run katra on :8080 with server.public_url
// http://localhost:5173 and use this server (`pnpm dev` for the login app,
// `pnpm dev:console` for the console): it proxies the rest of Katra, so pages,
// cookies, WebAuthn and the console's redirect URI share one origin.
export default defineConfig(({ mode }) => {
  const app = mode === "console" ? "console" : "login";
  const katra = "http://localhost:8080";
  const proxy: Record<string, string> =
    app === "login"
      ? { "/login/api": katra }
      : { "/login": katra, "/oauth2": katra, "/api": katra, "/.well-known": katra };
  return {
    // Vitest (mode "test") runs from web/ to find every app's tests.
    root: mode === "test" ? import.meta.dirname : resolve(import.meta.dirname, "src", app),
    base: `/${app}/`,
    publicDir: resolve(import.meta.dirname, "src/ui/public"),
    plugins: [react()],
    html: {
      // katra replaces this with a fresh nonce on every response (see
      // internal/web/app.go), matching its Content-Security-Policy.
      cspNonce: "KATRA_CSP_NONCE",
    },
    build: {
      // dist/ itself holds .gitkeep (Go embeds dist/, which must exist).
      outDir: resolve(import.meta.dirname, "dist", app),
      emptyOutDir: true,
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
      proxy,
    },
  };
});
