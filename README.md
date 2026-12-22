# Fireemu

[![CI](https://github.com/fireemu/fireemu/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fireemu/fireemu/actions/workflows/ci.yml)
[![Formal verification](https://github.com/fireemu/fireemu/actions/workflows/formal-verification.yml/badge.svg?branch=main)](https://github.com/fireemu/fireemu/actions/workflows/formal-verification.yml)
[![npm](https://img.shields.io/npm/v/fireemu)](https://www.npmjs.com/package/fireemu)

**Test against Firebase as it behaves in production.**

Fireemu 1.0.0 is a Firebase emulator written in C11. It ships as a single native binary (about 7 MB), requires no JVM and can cold-start in under 10 ms. Test against production-like validation — plus services and features missing from the official emulator, from Remote Config and App Check to TOTP MFA and a virtual clock.

Fireemu is an independent open-source project and is not affiliated with Google or Firebase.

What you get out of the box:

- **Composite index checks**: under the default `strict` settings, Firestore queries that need a composite index missing from `firestore.indexes.json` fail with `FAILED_PRECONDITION`, as in production.
- **Remote Config & App Check**: test services missing from the official emulator, including Remote Config template management and real-time updates, plus configurable App Check enforcement across Auth, Firestore, Storage, and callable functions.
- **Identity Platform & Auth flows**: test TOTP and SMS MFA, multi-tenancy, sign-up and sign-in blocking functions (and, under `strict`, `beforeEmailSent` for password-reset and email sign-in messages), and account policies through the standard Firebase SDKs.
- **Virtual clock**: freeze, set, or advance emulator time to test token expiry, TTL, and scheduled Node.js functions without waiting.
- **Isolated test worlds**: run integration tests in parallel with `fireemu/testing`, each with its own ports, data, Security Rules, Functions, and clock.
- **Fast native binary**: single native binary with no JVM required, installable via npm, Homebrew, Nix, or a standalone shell installer.

**Documentation:** <https://fireemu.github.io/fireemu/>

## Quick start

Install Fireemu via npm, Homebrew, the verified shell installer, or Nix, generate a config file, and start the emulators:

```sh
# npm (includes CLI + fireemu/testing, fireemu/vitest, fireemu/playwright)
npm install --save-dev fireemu
npx fireemu init

# Start the emulators (default UI: http://127.0.0.1:4000/ui/)
npx fireemu up
```

Or install the standalone `fireemu` binary (bundled with the Emulator UI and Functions runners; no Java or npm required):

```sh
# Homebrew (macOS / Linux)
brew install fireemu/tap/fireemu

# Verified shell installer (macOS / Linux; verifies SHA256SUMS)
curl -fsSL https://fireemu.github.io/fireemu/install.sh | sh

# Windows (PowerShell)
irm https://fireemu.github.io/fireemu/install.ps1 | iex

# Nix flakes
nix profile install github:fireemu/fireemu
```

If you use `fireemu/testing`, `fireemu/vitest`, or `fireemu/playwright`, install the `fireemu` npm package as well (you can point it at a standalone binary with `FIREEMU_BINARY_PATH=$(which fireemu)`).

Press `Ctrl+C` to stop. For test runs and CI, use `exec` to start Fireemu, inject the Firebase emulator environment variables, run your command, and shut down with its exit code:

```sh
npx fireemu exec -- npm test

# Start only the services you need
npx fireemu exec --only auth,firestore,storage -- npm test
```

The Firebase CLI names `emulators:start` and `emulators:exec` also work as aliases. By default, `up` and `exec` read `fireemu.toml` (or an existing `fireemu.json`) in the current directory, or fall back to the nearest `firebase.json`. Run `npx fireemu --help` for options, or `npx fireemu doctor` if startup fails.

**Requirements:**

- Node.js 20+
- macOS 13+ (Apple silicon, Intel), Linux (x86-64, arm64), or Windows 10+ (x86-64)
- Node.js Functions: `firebase-functions` v6 or v7
- Python Functions: Python 3.10–3.14 in the codebase's own `venv` with `firebase-functions` (macOS or Linux)

Guides: [Install and run](https://fireemu.github.io/fireemu/getting-started/install/), [Connect your app](https://fireemu.github.io/fireemu/getting-started/connect/), [Migrate from the Local Emulator Suite](https://fireemu.github.io/fireemu/getting-started/migrate/).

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

Use `world.resetState()` to restore the startup state while keeping the daemon endpoints, `world.rebaseline()` to recapture the baseline after `beforeAll` setup (such as `@firebase/rules-unit-testing` rule uploads), or `world.checkpoint()` and `world.restore()` for named restore points. The package also provides suite and worker fixtures via `fireemu/vitest` and `fireemu/playwright`.

See [Test worlds](https://fireemu.github.io/fireemu/guides/test-worlds/), [Time and scheduled functions](https://fireemu.github.io/fireemu/guides/time/), [docs/test-worlds.md](docs/test-worlds.md), and [Fault injection](docs/fault-injection.md) for testing retries and error handling.

## Supported services

| Product | What is supported | Docs |
|---|---|---|
| Cloud Firestore | Standard and Enterprise editions, composite index validation, Security Rules, subset of Enterprise Pipeline reads, local lexical text search | [Firestore](https://fireemu.github.io/fireemu/products/firestore/) |
| Firebase Authentication | Sign-in methods, TOTP/SMS MFA, multi-tenancy, OIDC/SAML providers, blocking functions (external IdP round-trips are out of scope) | [Auth](https://fireemu.github.io/fireemu/products/auth/) |
| Cloud Storage | Firebase and JSON APIs, Security Rules (opt-in V4 signed-URL signature verification under `strict`; V2 and POST policy signatures, IAM, `compose`, and notification configuration are out of scope) | [Storage](https://fireemu.github.io/fireemu/products/storage/) |
| Cloud Functions | HTTP, callable, event, task-queue, blocking, and virtual-clock scheduled functions (Node.js); Python codebases serve HTTP, callable, Firestore, Pub/Sub, Storage, Eventarc, database, scheduled, task-queue, and blocking triggers in real time | [Functions](https://fireemu.github.io/fireemu/products/functions/) |
| Cloud Pub/Sub & Eventarc | Topics, subscriptions, push/pull delivery, dead-letter topics, StreamingPull, and Eventarc custom events for Functions | [Pub/Sub & Eventarc](https://fireemu.github.io/fireemu/products/pubsub-eventarc/) |
| Firebase Realtime Database | REST, realtime protocol, Security Rules, export/import; partial support, verified against production for the recorded cases only (no parity claim against the official emulator yet) | [Realtime Database](https://fireemu.github.io/fireemu/products/realtime-database/) |
| Firebase Hosting | Hosting sites configured in `firebase.json`: static files, redirects, rewrites (including to functions of the same run), headers, clean URLs, localization (verified against production for recorded cases; no parity claim against the official emulator) | [Hosting](https://fireemu.github.io/fireemu/products/hosting/) |
| Firebase Remote Config | Client and server template administration, recorded Web, Android, and Apple SDK fetch and real-time updates, and publish-triggered functions. SDK tests supply their own Firebase Installations responses. | [Remote Config](docs/remote-config.md) |
| Firebase App Check | Local debug-token exchange and configurable enforcement for Authentication, Firestore, Storage, and callable functions (no real attestation providers or replay protection) | [App Check](https://fireemu.github.io/fireemu/products/app-check/) |

App Hosting and Data Connect are deferred, and Firebase Extensions is not planned. Fireemu also includes a local [Emulator UI](https://fireemu.github.io/fireemu/guides/ui/) for inspecting data, rules decisions, functions, and the virtual clock.

For detailed API coverage, see [Limitations](https://fireemu.github.io/fireemu/compatibility/limitations/), `npx fireemu capabilities` ([capabilities.json](spec/capabilities.json)), and the [Functions export inventory](docs/functions-export-inventory.md).

## Compatibility and profiles

Fireemu ships with two compatibility profiles:

| Profile | Purpose |
|---|---|
| `strict` (default) | Follows production Firebase behavior and constraints as closely as possible within the supported scope. Recommended for day-to-day testing and when migrating from the official emulator. |
| `emulator` | Tracks a pinned version of Google's official Local Emulator Suite (`firebase-tools` 15.28.2). Useful as a secondary target when checking alignment with the official emulator; you do not need it to migrate. |

Some production setup adds friction to local tests, such as signing keys, signed mock tokens, or enabling MFA and multi-tenancy through Admin API calls. Both profiles keep sensible development defaults for these, each with its own config key. In `strict`, `productionExact = true` turns production behavior back on for all of them (the `emulator` profile rejects it), and explicit settings still take precedence. See [Profiles and productionExact](https://fireemu.github.io/fireemu/guides/profiles/).

### Verification scope

The [engine verification guide](engine/VERIFICATION.md) describes how F* and Pulse verify selected kernels, PAL checks C contracts, PulseEquiv checks equivalence, Z3 discharges SMT obligations and TLA+ models concurrent behavior. The legacy Rust 0.x implementation is archived on the [legacy/rust-v0 branch](https://github.com/fireemu/fireemu/tree/legacy/rust-v0).

Fireemu's behavior is checked against recordings taken from real Firebase projects for the recorded cases listed in the [compatibility tables](https://fireemu.github.io/fireemu/compatibility/) (some recordings and harnesses are kept outside the public tree and are excluded from automated release replay); [docs/compatibility-contract.md](docs/compatibility-contract.md) documents how the checks run.

Local verification only covers the recorded scope. No local emulator reproduces real quota accounting, billing, IAM, organization policies, regional or network behavior, or backend rollouts, so test critical flows against a dedicated Firebase test project before relying solely on local runs in CI.

### Comparison with the official emulator

The official emulator comparison baseline is `firebase-tools 15.28.2`.

<details>
<summary>Formal compatibility statement</summary>

Fireemu is compatible with the listed Local Emulator Suite products as shipped by firebase-tools 15.28.2 -- Cloud Firestore, Firebase Authentication, Cloud Storage for Firebase, Cloud Functions, Cloud Pub/Sub and Eventarc, with Security Rules on the Firestore and Storage surfaces -- under the `emulator` compatibility profile and the evidence recorded in `spec/compatibility/contract.json`; it makes no complete-suite and no unqualified superset claim while the Realtime Database and Firebase Hosting are served without a parity claim against the official emulator (an open gap; both are verified against production for recorded cases), App Hosting and Data Connect are deferred and Firebase Extensions is not planned.

See [spec/compatibility/contract.json](spec/compatibility/contract.json) for the machine-checked contract.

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

- [Configuration files](https://fireemu.github.io/fireemu/guides/configuration/) and [Configuration schema](https://fireemu.github.io/fireemu/reference/configuration/) ([JSON Schema](spec/config/fireemu.schema.json))
- Guides: [Security Rules](https://fireemu.github.io/fireemu/guides/security-rules/), [Time and scheduled functions](https://fireemu.github.io/fireemu/guides/time/), [Export and import](https://fireemu.github.io/fireemu/guides/data/), [Emulator UI](https://fireemu.github.io/fireemu/guides/ui/), [CI and containers](https://fireemu.github.io/fireemu/guides/ci-and-containers/), [Troubleshooting](https://fireemu.github.io/fireemu/guides/troubleshooting/)
- [CLI reference](https://fireemu.github.io/fireemu/reference/cli/)

By default, all listeners bind to localhost. Read [CI and containers](https://fireemu.github.io/fireemu/guides/ci-and-containers/) before exposing emulator ports on a network interface.

## Performance

The [cold-start benchmark](engine/README.md) measures daemon readiness. SDK readiness also includes client setup and communication. In an earlier benchmark run on a GitHub Actions Linux runner (`emulator` profile, Firestore only, median of five paired trials), it was ready for the Firestore SDK in 140 ms and used 11 MiB of idle memory with an empty database (3,043 ms and 390 MiB for the official Firestore emulator in the same run). See [Performance](https://fireemu.github.io/fireemu/compatibility/performance/) for the method, the conditions and the full results.

## Reporting issues and contributing

When filing an issue, include your Fireemu and Firebase SDK versions, the profile (`strict` or `emulator`), the product involved, and a minimal reproduction. For compatibility bugs, note whether you are comparing against production Firebase or the official emulator, and strip any credentials or personal data from logs and configs.

Build and test instructions are in [docs/development.md](docs/development.md). Release notes live in [CHANGELOG.md](CHANGELOG.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
