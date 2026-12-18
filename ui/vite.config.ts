import { defineConfig } from "vitest/config";
import pulsec from "@pulsec/vite";
import pulsecVitest from "@pulsec/vitest";
import solid from "vite-plugin-solid";
import tailwindcss from "@tailwindcss/vite";

// The app is served by the daemon under /ui; in development `vite` proxies the API to a
// running daemon (FIREEMU_UI_PROXY, default http://127.0.0.1:4000).
const proxyTarget = process.env.FIREEMU_UI_PROXY ?? "http://127.0.0.1:4000";

// pulsec compiles the `.ts` modules. tsconfig sets `jsx: "preserve"`, so it leaves `.tsx` to
// vite-plugin-solid, which owns the Solid JSX transform.
const typescript = process.env.VITEST ? pulsecVitest() : pulsec();

export default defineConfig({
  base: "/ui/",
  plugins: [typescript, solid(), tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // `dist/.vite/manifest.json` feeds scripts/size-report.mjs; the daemon's build.rs does not
    // embed the `.vite` directory.
    manifest: true,
  },
  server: {
    port: 5173,
    strictPort: false,
    proxy: {
      "/ui/api": { target: proxyTarget, changeOrigin: false },
    },
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    globals: false,
  },
});
