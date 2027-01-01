# Check out in Chromium

Use Node.js 22.12+ on a machine with Chromium's system libraries.

```sh
npm install
npx playwright install chromium
npm test
npm run diagnose
```

The fixture calls `wireBrowser(page)` before navigation. A temporary loopback HTTP server serves the page and esbuild bundles the installed Firebase SDK. Clicking Checkout signs in anonymously, writes an order and reads its status back. `awaitIdle({ failOnError: true })` settles background work (and fails on Function invocation errors once you add Functions to `services`).

The diagnostic command runs just the CLI test against the endpoints supplied by `fireemu exec --dump-on-failure checkout-diag.json`. A separate fixture daemon would hide the browser traffic from the CLI. To try it, temporarily deny creates in `firestore.rules` and rerun the diagnostic command. Inspect the Rules denial locally, restore the rule and remove the bundle before sharing the folder.
