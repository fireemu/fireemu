---
title: Migrate from the Local Emulator Suite
description: Move a project from firebase emulators:exec to Fireemu and handle tests that fail under strict mode.
---

Fireemu reads your existing `firebase.json`, listens on the same default ports, and accepts the Firebase CLI command aliases, so moving an existing suite usually comes down to changing one command.

## Before you start

Make sure every service your tests need is on the [supported services list](../../#supported-products). Google's Local Emulator Suite also covers App Hosting, Data Connect, and Extensions, which Fireemu does not serve, and Realtime Database support is partial.

## Switch the commands

1. Install Fireemu and generate a `fireemu.toml` that points to your `firebase.json`:

   ```sh
   npm install --save-dev fireemu
   npx fireemu init --firebase-json firebase.json
   ```

   To mirror your live Firebase/GCP project's public settings automatically (Identity Platform MFA, password policy, OIDC/SAML providers, tenants, authorized domains, Firestore edition/location, Storage buckets/CORS, and App Check enforcement), inspect it over read-only HTTPS GETs instead:

   ```sh
   # Dry-run to stdout using existing gcloud credentials (secrets/keys are never emitted)
   npx fireemu init --from-project <project-id> --firebase-json firebase.json
   # Review the output, then add --write to save fireemu.toml
   npx fireemu init --from-project <project-id> --firebase-json firebase.json --write
   ```

   Leave `profile = "strict"` (the default) as is.

2. Swap the invocation in your scripts or CI workflow:

   | Before | After |
   |---|---|
   | `firebase emulators:exec "npm test"` | `fireemu exec -- npm test` |
   | `firebase emulators:start` | `fireemu up` |

   The aliases `fireemu emulators:exec` and `fireemu emulators:start` also work, and `exec` accepts the quoted single-string script form too.

3. Run your test suite.

## When a test fails under `strict`

A test that passed on the official emulator but fails under `strict` can expose a production constraint your app would also meet after deployment. Check the failure, then fix the app or test, or adjust only the specific setting below. Avoid switching the whole profile to `emulator`, which follows the official emulator's behavior instead of production's.

### Unsigned emulator ID tokens

`@firebase/rules-unit-testing`'s `authenticatedContext()` and the client SDK's `mockUserToken` work under `strict` by default.

- Set `auth.allowUnsignedIdTokens = false` to turn off the mock-token fallback on Security Rules surfaces and test production's refusal of unsigned tokens.
- When testing refusal with the SDK helper's default `iat: 0` / `exp: 3600`, move the clock past expiry; tokens minted by Fireemu that pass normal verification remain accepted.
- Set `auth.idTokenSigning = "session-rsa"` to reject all unsigned ID tokens.

See [Unsigned mock ID tokens](../../products/auth/#unsigned-mock-id-tokens).

### Named databases

Just as in production, declare each named Firestore database in the `firestore` array of `firebase.json` (with its `rules` and `indexes` files), or create it via the Admin API. A database created at runtime starts without Security Rules until you load rules for it ([Firestore named databases](../../products/firestore/#named-databases)).

### Composite indexes

Firestore checks queries against the indexes declared in `firestore.indexes.json` (referenced from `firebase.json`), matching production:

- Under `strict` with the default `firestore.missingIndexes = "refuse"`, queries missing an index fail with `FAILED_PRECONDITION` and a console link to create it.
- Under `strict`, an ordinary composite index with a single field in `indexes` is rejected when the file loads, as `firebase deploy` rejects it; use `fieldOverrides` instead. Forms production accepts, such as `(__name__ DESC)`, are accepted.
- If you want tests to keep running while you backfill missing indexes, set `firestore.missingIndexes = "report"`. Queries execute normally and each missing index is printed once per database to stderr, with production's refusal text and the `firestore.indexes.json` entry to add. `productionExact` does not override this setting.
- For `OR` queries that need multiple branch indexes, supplementary diagnostics on stderr list every missing branch index together so you can add them in one pass (deduplicated with a bounded cache). Under `strict` with `"refuse"`, the SDK error still includes the first creation link; under the `emulator` profile, the query runs.

**Recording missing indexes automatically**

When `fireemu exec` finishes under `strict`, it prints how many queries were rejected for missing indexes (including repeated queries). To collect those definitions in one pass, rerun the same suite in recording mode:

```sh
fireemu exec --profile strict --write-missing-indexes -- npm test
```

Recording mode lets the rejected queries run and merges the missing definitions into the configured index file (falling back to `firestore.indexes.json`). Pass `--write-missing-indexes=path/to/indexes.json` to target a specific database's file. Review the diff and rerun without the flag to verify under normal `strict` enforcement; recording never deploys indexes to Firebase.

### Settings that mirror your production project

If your production Firebase project uses non-default settings, run `npx fireemu init --from-project <project-id>` (read-only HTTPS GET, dry-run to stdout by default; add `--write` to save) to generate a secret-redacted `fireemu.toml` suggestion from your live project, or configure individual keys directly instead of changing the profile:

| Setting | Behavior under `strict` |
|---|---|
| `auth.improvedEmailPrivacy` | Email enumeration protection is enabled by default, matching new production projects. Set it to `false` only if your production project disables it; sign-ins then return `EMAIL_NOT_FOUND` and `INVALID_PASSWORD`. |
| `auth.mfa` | Multi-factor configuration. `strict` enables SMS and TOTP by default for convenience; `productionExact` starts with MFA off, matching a fresh production project ([Authentication MFA](../../products/auth/#multi-factor-authentication)). |
| `firestore.enforceLimits` | Enforces Standard edition query limits, as production always does. Keep it enabled unless you intentionally want to bypass those limits; under `strict`, this key toggles only query limits. |

**Local migration settings**

If local tests need narrower relaxations under `strict`, enable only the keys they require in `fireemu.toml`:

- `functions.passthroughEnv` (default `[]`): forwards named host environment variables (for example `["APP_MODE"]`) into Functions before dotenv files are loaded. Reserved names and credential variables are rejected.
- `functions.allowLocalhostOrigins` (default `false`): admits HTTP and HTTPS origins on `localhost`, `127.0.0.1`, and `[::1]` in strict Node Functions CORS allowlists.
- `auth.allowCrossProjectIdTokens` (default `false`): for cross-project tests only; lets Firestore, Storage, and Realtime Database Security Rules validate an ID token against the project in the token's audience even when it differs from the target project.

## Differences from the official CLI

- **Failed `--export-on-exit`**: if export fails after the test command succeeds, Fireemu exits 1, whereas the official CLI only warns and exits 0, so CI jobs that depend on exported data do not silently pass.
- **File ownership checks on Unix**: auto-discovered `fireemu.toml` and `firebase.json` files are loaded only when owned by a trusted user ([file ownership checks](../../guides/configuration/#file-ownership-checks)).
- **Projects without Security Rules**: under `strict`, a project with no rules loaded refuses client requests, matching a production project without a rules release ([Security Rules](../../guides/security-rules/)).

## Related

- [Connect your app](../connect/)
- [Profiles and productionExact](../../guides/profiles/)
- [Compatibility tables](../../compatibility/)
- [Limitations](../../compatibility/limitations/)
