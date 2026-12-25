import { defineConfig } from "vitest/config";
import pulsec from "@pulsec/vite";
import pulsecVitest from "@pulsec/vitest";
import tailwindcss from "@tailwindcss/vite";

// The app is served by the daemon under /ui; in development `vite` proxies the API to a
// running daemon (FIREEMU_UI_PROXY, default http://127.0.0.1:4000).
const proxyTarget = process.env.FIREEMU_UI_PROXY ?? "http://127.0.0.1:4000";

// pulsec compiles both `.ts` and Solid `.tsx`/`.jsx` modules natively.
const typescript = process.env.VITEST ? pulsecVitest({ jsx: "solid" }) : pulsec({ jsx: "solid" });

export default defineConfig({
  base: "/ui/",
  plugins: [typescript, tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: false,
    // Share one gzip dictionary across all routes in the native bundle.
    rolldownOptions: { output: { codeSplitting: false } },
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
