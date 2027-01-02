# Fireemu

[![CI](https://github.com/fireemu/fireemu/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fireemu/fireemu/actions/workflows/ci.yml)
[![Formal verification](https://github.com/fireemu/fireemu/actions/workflows/formal-verification.yml/badge.svg?branch=main)](https://github.com/fireemu/fireemu/actions/workflows/formal-verification.yml)
[![npm](https://img.shields.io/npm/v/fireemu)](https://www.npmjs.com/package/fireemu)

**Test against Firebase as it behaves in production.**

Fireemu is a single native binary Firebase emulator under 10 MB that starts in milliseconds without a JVM and validates against production-like rules. Run parallel tests with isolated test worlds and a virtual clock, plus services missing from the official emulator like Remote Config, App Check, and TOTP MFA.

Fireemu is an independent open-source project and is not affiliated with Google or Firebase.

What you get out of the box:

- **Composite index checks**: under the default `strict` settings, Firestore queries that need a composite index missing from `firestore.indexes.json` fail with `FAILED_PRECONDITION`, as in production. For test-only assertion queries that should not pollute `firestore.indexes.json`, use the read-only assertion port (`world.firestore.assertAddress` / `firestore.assertionPort`) or per-request assertion header (`world.firestore.assertHeaders`).
- **Remote Config & App Check**: test services missing from the official emulator, including Remote Config template management and real-time updates, plus configurable App Check enforcement across Auth, Firestore, Storage, and callable functions.
- **Identity Platform & Auth flows**: test TOTP and SMS MFA, multi-tenancy, sign-up and sign-in blocking functions (and, under `strict`, `beforeEmailSent` for password-reset and email sign-in messages), and account policies through the standard Firebase SDKs.
- **Virtual clock**: freeze, set, or advance emulator time to test token expiry, TTL, and scheduled Node.js functions without waiting.
- **Isolated test worlds**: run integration tests in parallel with `fireemu/testing`, each with its own ports, data, Security Rules, Functions, and clock.
- **Read-only production config import**: run `npx fireemu init --from-project <project-id>` to inspect your live Firebase/GCP project over read-only HTTPS GET APIs (using existing `gcloud` credentials) and suggest a validated, secret-redacted `fireemu.toml` mirroring Identity Platform, Firestore, Storage, and App Check settings.
- **Fast native binary**: single native binary with no JVM required, installable via npm, Homebrew, Nix, or a standalone shell installer.

**Documentation:** <https://fireemu.github.io/>

## Quick start

Install Fireemu via npm, Homebrew, the verified shell installer, or Nix, generate a config file, and start the emulators:

```sh
# npm (includes CLI + fireemu/testing, fireemu/vitest, fireemu/playwright)
npm install --save-dev fireemu
npx fireemu init

# Or suggest fireemu.toml from your live Firebase/GCP project (read-only HTTPS GET,
# dry-run to stdout with secrets omitted; add --write to save):
npx fireemu init --from-project <project-id>

# Start the emulators (default UI: http://127.0.0.1:4000/ui/)
npx fireemu up
```

Or install the standalone `fireemu` binary (bundled with the Emulator UI and Functions runners; no Java or npm required):

```sh
# Homebrew (macOS / Linux)
brew install fireemu/tap/fireemu

# Verified shell installer (macOS / Linux; verifies SHA256SUMS)
curl -fsSL https://fireemu.github.io/install.sh | sh

# Windows (PowerShell)
irm https://fireemu.github.io/install.ps1 | iex

# Nix flakes
nix profile install github:fireemu/fireemu
```

If you use `fireemu/testing`, `fireemu/vitest`, or `fireemu/playwright`, install the `fireemu` npm package as well (you can point it at a standalone binary with `FIREEMU_BINARY_PATH=$(which fireemu)`).

Press `Ctrl+C` to stop. For test runs and CI, use `exec` to start Fireemu, inject the Firebase emulator environment variables, run your command, and shut down with its exit code:

```sh
npx fireemu exec -- npm test

# Start only the services you need
npx fireemu exec --only auth,firestore,storage -- npm test

# Save a redacted failure diagnostic bundle if the test command fails
npx fireemu exec --dump-on-failure ./fireemu-diag.json -- npm test
```

The Firebase CLI names `emulators:start` and `emulators:exec` also work as aliases. By default, `up` and `exec` read `fireemu.toml` (or an existing `fireemu.json`) in the current directory, or fall back to the nearest `firebase.json`. Run `npx fireemu --help` for options, `npx fireemu ctl diagnose` to fetch a redacted diagnostic bundle from a running suite, or `npx fireemu doctor` if startup fails.

**Requirements:**

- Node.js 20+
- macOS 13+ (Apple silicon, Intel), Linux (x86-64, arm64), or Windows 10+ (x86-64)
- Node.js Functions: `firebase-functions` v6 or v7
- Python Functions: Python 3.10–3.15 in the codebase's own `venv` with `firebase-functions` (macOS or Linux)

Guides: [Install and run](https://fireemu.github.io/getting-started/install/), [Connect your app](https://fireemu.github.io/getting-started/connect/), [Migrate from the Local Emulator Suite](https://fireemu.github.io/getting-started/migrate/).

### Parallel tests with isolated worlds

The `fireemu` package exports `fireemu/testing` for spinning up isolated emulator instances per test, and `fireemu/control` for calling the control API. `withTestWorld` handles startup and teardown automatically, even when a test throws:

```js
import { withTestWorld } from 'fireemu/testing';

await withTestWorld(
  { services: ['auth', 'firestore'], clockStart: '2026-01-31T23:59:00Z' },
  async (world) => {
    await world.clock.advance(60_000);
    await world.run(process.execPath, ['./test.mjs']);
  },
);
```

Use `world.clone()` (or `world.clone({ functions: 'isolate' })` for a dedicated Functions worker per clone) to fork a seeded world with copy-on-write data, isolated Security Rules, and an independent virtual clock; `world.resetState()` to restore the startup state while keeping the daemon endpoints; `world.rebaseline()` to recapture the baseline after `beforeAll` setup (such as `@firebase/rules-unit-testing` rule uploads); or `world.checkpoint()` and `world.restore()` for named restore points. The package also provides suite and worker fixtures via `fireemu/vitest` and `fireemu/playwright`.

With `createFireemuFixtures()` from `fireemu/playwright`, call `wireBrowser` before navigation. Pass a context for all its pages or a single page for just that page.

```ts
test('opens the app', async ({ fireemu, context, page }) => {
  await fireemu.wireBrowser(context);
  await page.goto('/');
  await fireemu.awaitIdle({ failOnError: true });
});
```

The app can read `window.__FIREEMU__` during startup and use its `sdkConfig`, `endpoints`, `projectId`, and `profile` to configure Firebase and connect to the emulators. Pass `{ globalName: 'myWorld' }` as the second argument to use `window.myWorld`. Only wire trusted test pages. Wiring is opt-in and applies to future documents. `awaitIdle({ failOnError: true })` rejects if Functions reports new dead-lettered events or failed tasks since the last `awaitIdle`, `resetState`, or `restore` (or since startup on the first wait). A session `/reset` clears failed tasks and retains dead letters. A snapshot `:restore` clears both. When the daemon epoch advances, the SDK counts failed tasks from zero and keeps the previous dead-letter count unless the observed count dropped, which indicates a restore. Late responses from older epochs are ignored, and counts within an epoch never move backward. On daemons without epochs, a decrease resets that counter’s baseline.

See [Test worlds](https://fireemu.github.io/guides/test-worlds/), [Time and scheduled functions](https://fireemu.github.io/guides/time/), [docs/test-worlds.md](docs/test-worlds.md), and [Fault injection](docs/fault-injection.md) for testing retries and error handling.

## Supported services

| Product | What is supported | Docs |
|---|---|---|
| Cloud Firestore | Standard and Enterprise editions, composite index validation, Security Rules, subset of Enterprise Pipeline reads, `update`/`delete` DML, and correlated subqueries, local lexical text search | [Firestore](https://fireemu.github.io/products/firestore/) |
| Firebase Authentication | Sign-in methods, TOTP/SMS MFA, multi-tenancy, OIDC/SAML providers, blocking functions (external IdP round-trips are out of scope) | [Auth](https://fireemu.github.io/products/auth/) |
| Cloud Storage | Firebase, JSON, and XML APIs, Object `/compose`, Security Rules (opt-in V4 signed-URL signature verification under `strict`; V2 and POST policy signatures, IAM, and notification configuration are out of scope) | [Storage](https://fireemu.github.io/products/storage/) |
| Cloud Functions | HTTP, callable, event, task-queue, blocking, and virtual-clock scheduled functions (Node.js); Python codebases serve HTTP, callable, Firestore, Pub/Sub, Storage, Eventarc, database, scheduled, task-queue, and blocking triggers with real time by default and optional virtual wall time (`functions.clock.date = "virtual"`) | [Functions](https://fireemu.github.io/products/functions/) |
| Cloud Pub/Sub & Eventarc | Topics, subscriptions, `AVRO`/`PROTOCOL_BUFFER` schema validation, push/pull delivery, dead-letter topics, StreamingPull, and Eventarc custom events for Functions | [Pub/Sub & Eventarc](https://fireemu.github.io/products/pubsub-eventarc/) |
| Firebase Realtime Database | REST, realtime protocol, Security Rules, export/import; partial support, verified against production for the recorded cases only (no parity claim against the official emulator yet) | [Realtime Database](https://fireemu.github.io/products/realtime-database/) |
| Firebase Hosting | Hosting sites configured in `firebase.json`: static files, redirects, rewrites, headers, clean URLs, and localization — verified against 279 recorded preview-channel requests with [known differences](https://fireemu.github.io/products/hosting/#known-differences-and-unrecorded-answers). Same-run Functions rewrites, multi-site, and deploy targets are tested locally. No official-emulator parity claim. | [Hosting](https://fireemu.github.io/products/hosting/) |
| Firebase Remote Config | Client and server template administration, automatic loading from `remoteconfig.template` and client `:fetch` condition evaluation since v1.8.0, recorded Web, Android, and Apple SDK fetch and real-time updates, and publish-triggered functions. SDK tests supply their own Firebase Installations responses. | [Remote Config](https://fireemu.github.io/products/remote-config/) |
| Firebase App Check | Local debug-token exchange, configurable enforcement for Authentication, Firestore, Storage, and callable functions, and local limited-use token replay detection for Node Admin SDK and Node callables (real device attestation providers are not supported) | [App Check](https://fireemu.github.io/products/app-check/) |

App Hosting and Data Connect are deferred, and Firebase Extensions is not planned. Fireemu also includes a local [Emulator UI](https://fireemu.github.io/guides/ui/) for inspecting data, rules decisions, functions, and the virtual clock.

For detailed API coverage, see [Limitations](https://fireemu.github.io/compatibility/limitations/), `npx fireemu capabilities` ([capabilities.json](spec/capabilities.json)), and the [Functions export inventory](docs/functions-export-inventory.md).

## Compatibility and profiles

Fireemu ships with two compatibility profiles:

| Profile | Purpose |
|---|---|
| `strict` (default) | Follows production Firebase behavior and constraints as closely as possible within the supported scope. Recommended for day-to-day testing and when migrating from the official emulator. |
| `emulator` | Tracks a pinned version of Google's official Local Emulator Suite (`firebase-tools` 16.0.1). Useful as a secondary target when checking alignment with the official emulator; you do not need it to migrate. |

Some production setup adds friction to local tests, such as signing keys, signed mock tokens, or enabling MFA and multi-tenancy through Admin API calls. Both profiles keep sensible development defaults for these, each with its own config key. In `strict`, `productionExact = true` turns production behavior back on for all of them (the `emulator` profile rejects it), and explicit settings still take precedence. See [Profiles and productionExact](https://fireemu.github.io/guides/profiles/).

### Verification scope

The [engine verification guide](engine/VERIFICATION.md) covers the formal verification layers: F* and Pulse for selected kernels, PAL for C contracts, PulseEquiv for equivalence, Z3 for SMT obligations, and TLA+ for concurrent behavior. The legacy Rust 0.x implementation is archived on the [legacy/rust-v0 branch](https://github.com/fireemu/fireemu/tree/legacy/rust-v0).

Run `make -C engine diff-test` for offline Pipeline double formatting, Firestore query consistency, calendar, Remote Config and RTDB Rules checks. The bundled formatter needs `rustc`. No external checkout is required. For CLI comparisons, run `make -C engine conformance-reference FEMU_BASELINE_CLI=/absolute/path/to/another/femu_cli`. Some scenarios require SDK dependencies or pin differences specific to the original baseline. Source-based comparisons are optional and require an explicit `FEMU_ORACLE_SOURCES` archive containing the original crates.

Fireemu's behavior is checked against recordings taken from real Firebase projects for the recorded cases listed in the [compatibility tables](https://fireemu.github.io/compatibility/) (some recordings and harnesses are kept outside the public tree and are excluded from automated release replay); [docs/compatibility-contract.md](docs/compatibility-contract.md) documents how the checks run.

Local verification only covers the recorded scope. No local emulator reproduces real quota accounting, billing, IAM, organization policies, regional or network behavior, or backend rollouts, so test critical flows against a dedicated Firebase test project before relying solely on local runs in CI.

### Comparison with the official emulator

The official emulator comparison baseline is `firebase-tools 16.0.1`.

<details>
<summary>Formal compatibility statement</summary>

Fireemu is compatible with the listed Local Emulator Suite products as shipped by firebase-tools 16.0.1 -- Cloud Firestore, Firebase Authentication, Cloud Storage for Firebase, Cloud Functions, Cloud Pub/Sub and Eventarc, with Security Rules on the Firestore and Storage surfaces -- under the `emulator` compatibility profile and the evidence recorded in `spec/compatibility/contract.json`; it makes no complete-suite and no unqualified superset claim while the Realtime Database and Firebase Hosting are served without a parity claim against the official emulator (an open gap; both are verified against production for recorded cases), App Hosting and Data Connect are deferred and Firebase Extensions is not planned.

See [spec/compatibility/contract.json](spec/compatibility/contract.json) for the machine-checked contract. Run `python3 -B scripts/check-contract-docs.py` to validate public references and benchmark figures.

</details>

## Configuration

`npx fireemu init` creates a minimal `fireemu.toml`:

```toml
#:schema https://raw.githubusercontent.com/fireemu/fireemu/v1.0.0/spec/config/fireemu.schema.json
schemaVersion = 1
profile = "strict"
firestore.apiMode = "native"
firestore.edition = "standard"
```

Keep Fireemu-specific options in `fireemu.toml` and point it at your existing `firebase.json` with `npx fireemu init --firebase-json firebase.json`. If `fireemu.toml` already exists, set top-level `firebaseJson = "firebase.json"` before any `[table]` header (or replace an existing `firebaseJson` entry) and verify with `npx fireemu up --plan` instead of overwriting the file with `--force`. Rules, indexes, Functions codebases, and ports are read from `firebase.json` on each start.

In a released binary, the `#:schema` line names the schema of that release (`v1.0.0` above is an example), so the editor checks against what the installed version accepts. A build from source writes the `main` location.

Useful config commands:

- `npx fireemu config show`: print effective values and where each setting came from
- `npx fireemu config lint --deny-ineffective`: fail when the configuration sets a key that is accepted but has no effect (unless it is on the lint allow-list)
- `npx fireemu config schema --out fireemu.schema.json`: export the installed binary's JSON Schema for offline editor completion

More documentation:

- [Configuration files](https://fireemu.github.io/guides/configuration/) and [Configuration schema](https://fireemu.github.io/reference/configuration/) ([JSON Schema](spec/config/fireemu.schema.json))
- Guides: [Security Rules](https://fireemu.github.io/guides/security-rules/), [Time and scheduled functions](https://fireemu.github.io/guides/time/), [Export and import](https://fireemu.github.io/guides/data/), [Emulator UI](https://fireemu.github.io/guides/ui/), [CI and containers](https://fireemu.github.io/guides/ci-and-containers/), [Troubleshooting](https://fireemu.github.io/guides/troubleshooting/)
- [CLI reference](https://fireemu.github.io/reference/cli/)

By default, all listeners bind to localhost. Read [CI and containers](https://fireemu.github.io/guides/ci-and-containers/) before exposing emulator ports on a network interface.

## Performance

The daemon cold-start benchmark measures daemon readiness, whereas SDK readiness also includes client setup and communication. See [Performance](https://fireemu.github.io/compatibility/performance/) for the latest paired benchmark numbers (`1.10.0` vs `firebase-tools 16.0.1`), method, conditions, and full results.

## Reporting issues and contributing

When filing an issue, include your Fireemu and Firebase SDK versions, the profile (`strict` or `emulator`), the product involved, and a minimal reproduction. For compatibility bugs, note whether you are comparing against production Firebase or the official emulator, and strip any credentials or personal data from logs and configs.

Build and test instructions are in [docs/development.md](docs/development.md). Release notes live in [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
