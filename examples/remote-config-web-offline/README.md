# Offline Remote Config Web SDK Example

This example demonstrates running the real Firebase Web Remote Config SDK (`firebase/remote-config`) against a local Fireemu daemon in a fresh browser with all outbound internet access blocked.

## What is handled where

- **Local test HTTP server (`127.0.0.1:<port>`)** serves:
  - The test page (`/`) with an inline `<script type="importmap">` mapping Firebase's `gstatic.com` ESM imports to local `/sdk/*` routes
  - The locally installed `firebase` ESM bundles (`/sdk/firebase-app.js`, `/sdk/firebase-remote-config.js`, `/sdk/firebase-installations.js`) directly from `node_modules/firebase`
- **Fireemu control endpoint (`127.0.0.1:<control-port>`)** handles:
  - Client template publishing (`PUT /v1/projects/<project>/remoteConfig`)
  - Web SDK `fetchAndActivate` (`POST /v1/projects/<project>/namespaces/firebase:fetch`)
  - Web SDK real-time invalidations (`POST /v1/projects/<project>/namespaces/firebase:streamFetchInvalidations`)
- **Scoped Playwright Installations fixture (`firebaseinstallations.googleapis.com`)** handles:
  - Installation creation (`POST /v1/projects/*/installations`)
  - Auth token refresh (`POST /v1/projects/*/installations/*/authTokens:generate`)
  - Installation deletion (`DELETE /v1/projects/*/installations/*`)
- All other outbound network requests are aborted to prove the test runs completely offline.

## Running

Install `playwright`, `firebase`, and `fireemu` (or set `FIREEMU_BINARY_PATH` to a local `fireemu` binary), then run:

```sh
FIREEMU_BINARY_PATH=/path/to/fireemu node examples/remote-config-web-offline/example.spec.mjs
```
