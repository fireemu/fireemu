# Migrating a Firebase project

Run `fireemu doctor` from the project directory to check the startup plan. Use `fireemu up --plan` to see the selected services and Functions directories. A missing Functions source resolves to `functions` beside `firebase.json`. The directory must exist.

The reader accepts a leading UTF-8 BOM and line or block comments in `firebase.json`. Unknown configuration keys can produce startup warnings. Run `fireemu config lint` to catch misspelled keys before committing. The Firestore edition applies to the whole emulator. When several database entries specify an edition, the last explicit value wins. An explicit `emulators.firestore.edition` overrides that value.

## Recording missing Firestore indexes

Run your tests with the strict profile. A query that needs a missing index fails with `FAILED_PRECONDITION`. On exit, `fireemu exec` reports how many queries were rejected, including repeated queries.

To collect the missing definitions, rerun the same tests in recording mode.

```sh
fireemu exec --profile strict --write-missing-indexes -- npm test
```

Recording mode lets those queries run and merges the reported definitions into the configured index file, falling back to `firestore.indexes.json`. Use `--write-missing-indexes=path/to/indexes.json` to select an output file for a specific database. Review the diff and rerun the tests without the flag to verify the indexes under normal strict behavior. Recording does not deploy indexes to Firebase.

## Local migration settings

Enable only the relaxations your local tests need in `fireemu.toml`:

- `functions.passthroughEnv` (default `[]`): under `strict`, forwards named host environment variables (for example `["APP_MODE"]`) into Functions before dotenv files are loaded. Reserved names and credential variables are rejected.
- `functions.allowLocalhostOrigins` (default `false`): under `strict`, admits HTTP and HTTPS origins on `localhost`, `127.0.0.1`, and `[::1]` in Node Functions CORS allowlists.
- `auth.allowCrossProjectIdTokens` (default `false`): for cross-project tests only; lets Firestore, Storage, and Realtime Database Security Rules validate an ID token against the project in the token's audience even when it differs from the target project.

## Modern SSR and Fetch-API web frameworks behind Hosting rewrites

When running SvelteKit, Astro, Next.js App Router, Hono, or React Router inside a Cloud Function behind a Firebase Hosting rewrite:

- **`X-Forwarded-Host` and `X-Forwarded-Proto`:** Hosting rewrites set `X-Forwarded-Host` to the incoming Hosting `Host` header (for example `127.0.0.1:5000`) and `X-Original-Url` to the original target. Under `strict`, the Functions runtime replaces incoming `X-Forwarded-Proto` with `http` under development defaults (`productionExact: false`) and `https` when `productionExact: true` (matching deployed Hosting and Cloud Run). Frameworks that run CSRF or origin checks using `ORIGIN`, `PROTOCOL_HEADER=x-forwarded-proto`, and `HOST_HEADER=x-forwarded-host` (such as SvelteKit, Astro, Hono, and React Router) match local `http://` browser requests under `strict` dev defaults; under `productionExact: true`, `X-Forwarded-Proto: https` can trigger cross-site origin rejections unless `ORIGIN` is pinned to the local HTTP Hosting URL or traffic terminates local TLS.
- **`__session` cookie forwarding:** Matching production Firebase Hosting, only the `__session` cookie is forwarded to rewritten functions (in both `strict` and `emulator` profiles); all other cookies are stripped. Keep session, auth, and CSRF state inside `__session`.
- **`req.rawBody` replay:** Like Cloud Functions `functions-framework`, Fireemu's Node Functions runner consumes the incoming HTTP body stream before calling `onRequest` to populate `req.rawBody` and `req.body`. Frameworks and Fetch `Request` adapters that read directly from the `req` stream (such as Next.js App Router / Server Actions or Fetch `Request` adapters for Hono, SvelteKit, Astro, and React Router) can hang or see an empty body unless they build the `Request` body (or replay a readable stream) from `req.rawBody`.
