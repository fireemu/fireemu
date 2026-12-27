---
title: Test worlds
description: Run parallel integration tests in independent worlds, each with its own clock, ports and data, using the fireemu/testing helper.
---

The `fireemu/testing` helper starts independent worlds for parallel tests. Each world has its own daemon, ports, clock and data, even with the same project ID. Use one when a test changes the clock, Rules or Functions: a session inside one daemon shares all three with the daemon.

A world pins its clock start, so its clock stands still and a test moves it by hand (see [Time and scheduled functions](../time/)).

## Clock scope and reset

Read these two sections before you write a test: they say what a clock move does not reach and what `reset()` makes stale.

### What a clock move reaches

`world.clock` moves the daemon's clock. It does not move the clock of your test process or of anything you start.

| Surface | Moved by `world.clock`? |
| --- | --- |
| Node Functions `Date`, `Date.now()`, `new Date()` | Yes, by default in a world (`functions.clock.date` is `virtual`). |
| Python Functions application dates | Yes from v0.69.0 when `functions.clock.date` is `virtual`. |
| Security Rules `request.time`, Auth, Storage and App Check timestamps | Yes. |
| Cloud Tasks schedule times, retry backoff and rate refill | Yes, by default in a world (`functions.clock.tasks` is `virtual`). |
| Scheduled Functions | Yes. |
| Functions JavaScript timers (`setTimeout`, `setInterval`) | No by default (`functions.clock.timers` is `real`). With `timers: 'virtual'` a move makes them due and `world.clock.runDue()` runs them. |
| The test process: `Date.now()`, `performance.now()`, its timers | No. Pass explicit instants to your own helpers. |
| Commands started with `world.run()`: their `Date.now()` and `performance.now()` | No. They only receive routing to the world. |
| External services and anything else outside the daemon | No. |

### What `reset()` invalidates

`world.reset()` stops the daemon and starts a new one, a new *generation*, from the snapshot taken when the world was created.

- Everything you read from the old generation is stale: `world.endpoints`, `world.environment`, `world.uiUrl`, Hosting URLs, SDK instances and clients built from them, and control clients created from the old control URL and token. Read the getters again and reconnect after `reset()` resolves.
- `world.control()`, `world.clock.*` and `world.run()` always use the current generation. A client made with `createControlClient({ env: world.environment })` or with an explicit origin and token keeps the old generation's endpoint and credential: create it again after `reset()`.
- Commands started with `world.run()` in the old generation are terminated.
- `reset()` returns to the *creation snapshot*, not to your current sources. Edits made to Functions code, Rules, indexes or configuration after the world was created are not picked up. Create a new world to use them.

### Reset state without restarting

Starting in Fireemu v0.69.0, `await world.resetState()` or `await world.reset({ mode: 'state' })` restores the startup session snapshot without changing ports or generation. It restores captured service state and the daemon clock, including whether it was running. Use `world.reset()` to restore the generation's input files and stop commands started with `world.run()`.

```ts
const baseline = await world.checkpoint('before-import');
try {
  // Make changes in the world, then return to this checkpoint.
  await world.restore(baseline);
} finally {
  await world.deleteCheckpoint(baseline);
}
```

Checkpoints use the session snapshot count and byte budgets. The startup baseline occupies one slot. Wait for idle work before capturing a checkpoint; restoring a checkpoint created with `allowNonQuiescent: true` discards any pending or queued background tasks and events that were in flight when the checkpoint was taken. If your suite loads Security Rules or seeds data after startup (for example, via `@firebase/rules-unit-testing`'s `initializeTestEnvironment()` in `beforeAll`), call `await world.rebaseline()` (or `await fx.rebaseline()` in `fireemu/vitest`) at the end of `beforeAll` so later `resetState()` calls keep those rules and seed state. State restore restarts Functions runners and waits for previously started runners to become ready. If the baseline could not be captured, `resetState()` reports the capture error. Use restart mode for a new generation.

## Start a world

```js
import { withTestWorld } from 'fireemu/testing';

await withTestWorld(
  {
    projectId: 'demo-parallel',
    clockStart: '2026-01-31T23:59:00Z',
    functionsSource: './functions',
    services: ['auth', 'firestore', 'storage', 'functions'],
  },
  async (world) => {
    await world.clock.advance(59999); // milliseconds: one millisecond before midnight
    await world.run(process.execPath, ['./trial-before-expiry.mjs']);
    await world.clock.advance(1);
    await world.run(process.execPath, ['./trial-expired.mjs']);
  },
);
```

- `world.run` launches a command with the world's project and emulator hosts.
- `world.reset()` starts the world again from its creation snapshot.
- `world.dispose()` stops the world and removes its files. `withTestWorld` disposes it for you, also when the callback throws.

Separate worlds isolate their clocks, Rules, Functions and service state.

The `fireemu/control` client also works in `fireemu exec` commands and shares URL resolution and authentication with `world.control()`, so callers do not need to concatenate control URLs (see the [test worlds guide](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md)).

### Several worlds in one test

- With `Promise.all`, give each world its own `withTestWorld()` so every world is disposed even when a sibling fails.
- Worlds that must coexist inside one test are created with `Promise.allSettled` and disposed in `finally`.
- `Promise.all([createTestWorld(), ...])` followed by `try/finally` leaks the worlds that started when one creation fails (see the [test worlds guide](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#create-parallel-worlds)).

## Clone a seeded world

Seed one world, then give each test a copy of it. `world.clone()` returns another world with its own `id`, ports, clock and credentials that starts from the parent's current data. Changes in a clone never reach the parent or another clone.

```ts
import { withClonedWorld, withTestWorld } from 'fireemu/testing';

await withTestWorld({ services: ['auth', 'firestore'] }, async (world) => {
  await world.run(process.execPath, ['./seed.mjs']);
  await Promise.all([
    withClonedWorld(world, (clone) => clone.run(process.execPath, ['./checkout.test.mjs'])),
    withClonedWorld(world, async (clone) => {
      await clone.clock.advance({ days: 30 });
      await clone.run(process.execPath, ['./expiry.test.mjs']);
    }),
  ]);
});
```

- A clone runs inside the parent's daemon and shares unchanged data with it, so it needs no second startup or seeding.
- It starts with the parent's Firestore, Auth, Storage, Realtime Database and Pub/Sub data and its Security Rules. Hosting, the UI, the Hub and named checkpoints are not copied.
- When the parent runs Functions, say what the clone gets. `{ functions: 'isolate' }` starts a worker for the clone alone, on the clone's endpoints and clock; `{ functions: 'none' }` clones the data without Functions and is much faster. Neither copies work that is still queued or running, so call `awaitIdle()` on the parent first.
- `clone.dispose()` closes the clone, and `withClonedWorld` calls it for you, also when the callback throws. Disposing the parent or calling `reset()` on it disposes its clones too.
- `clone.reset()` and `clone.resetState()` return the clone to the state it was made with, on the same ports.
- One daemon holds up to 32 clones by default (configurable up to 1024 via `daemon.maxWorlds` or `FIREEMU_MAX_WORLDS`). `clone()` is limited to one generation from the parent daemon: calling `clone()` on a cloned world returns HTTP 409 `FAILED_PRECONDITION`. Use checkpoints (`checkpoint()` / `restore()`) or re-seeding on the parent daemon for multi-stage fixtures.
- Clones run across an on-demand pool of shard reactor threads (`daemon.worldThreads` or `FIREEMU_WORLD_THREADS`, defaulting to `"auto"`, scaling up to `min(maxWorlds, clamp(cpus - 1, 1, 32))`), so parallel clones use multiple CPU cores while zero-clone runs keep single-threaded overhead at zero. Set `daemon.worldThreads = 0` (or `FIREEMU_WORLD_THREADS=0`) to run clones inline on the parent daemon's single event loop for deterministic debugging.

## Test a Hosting site

Select `hosting` to serve the sites in `firebase.json` on ports assigned to your world. Include `functions` for Functions rewrites and select the services that those functions use.

```js
import { withTestWorld } from 'fireemu/testing';

await withTestWorld(
  { firebaseJson: 'firebase.json', services: ['hosting', 'functions', 'firestore'] },
  async (world) => {
    const url = world.hostingUrl;
    if (!url) throw new Error('The world has no Hosting site');
    await page.goto(url); // The page can call /api/items on the same origin.
  },
);
```

`world.hostingUrl` is the first site's URL. `world.endpoints.hosting` describes that site's endpoint, and `world.hostingSites` lists each site's `site` and `url` in configuration order. A site without an explicit name or target uses the world’s project ID. When Hosting is off, the primary URL and endpoint are undefined and the site list is empty.

Concurrent browser workers can use the same project ID and relative API paths. Each worker should open the URL from its own world. A reset restores the site's public files and the Firestore and Realtime Database Rules captured at creation. Read the Hosting URLs again after each reset.

## Move the clock by calendar units

`world.clock.advance` also takes an ISO 8601 duration or calendar units, and `world.clock.to` moves to the start or end of a day, month or year. Calendar units and anchors use `timeZone`, else the world's `scheduler.defaultTimeZone`, else UTC; the rules are in [Time and scheduled functions](../time/#move-the-clock-by-a-duration-or-to-a-calendar-boundary).

```js
await world.clock.advance({ months: 1 });                      // January 31 becomes February 28 or 29
await world.clock.advance('PT36H');                            // exact elapsed time
await world.clock.advance({ days: -3 }, { allowBackwards: true });
await world.clock.to('endOfMonth');                            // 23:59:59.999999 local time
await world.clock.to('startOfMonth', { duration: { months: 1 }, timeZone: 'Asia/Tokyo' });
```

A number is still milliseconds, and `{ seconds }` / `{ millis }` objects move by exact time as before. Calendar units cannot be combined with `millis`, and all of them must have the same sign. `world.clock.to` uses `clock:set`, so a target earlier than the current time needs `allowBackwards: true`. `advanceAndSettle` takes the same durations, with `timeZone` and `allowBackwards` among its options. The `timeZone` and `allowBackwards` options on `advance` and `advanceAndSettle` apply to ISO 8601 strings and calendar-unit objects. Numbers and the `{ seconds }` and `{ millis }` forms reject those options.

## Advance the clock and wait for work

`world.clock.advanceAndSettle(duration, { scope, timeoutSeconds, runTimers })` advances the clock, runs due virtual timers and waits for the daemon to be idle, in that order. The default scope is `runnable`, which does not wait for work scheduled beyond the move. It rejects when the move fails or the wait times out.

```js
const { clock, timers, idle } = await world.clock.advanceAndSettle({ seconds: 60 });
```

A concurrent `awaitIdle` and clock move also work, because a pending `awaitIdle` does not hold up later clock calls on the same world:

```js
await Promise.all([
  world.control('POST', 'sessions/default:awaitIdle', { timeoutSeconds: 20 }),
  world.clock.advance({ seconds: 60 }),
]);
```

`reset()` and `dispose()` cancel a pending wait instead of waiting for its budget. The ordering rules are in the [test worlds guide](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#advance-the-clock-and-wait-for-work).

## Wait for runnable work

`POST /v1/sessions/default:awaitIdle` accepts `{ "scope": "runnable" }` (since v0.26.0). In a world:

```js
await world.control('POST', 'sessions/default:awaitIdle', { scope: 'runnable' });
```

- The `runnable` scope excludes future **Cloud Tasks** schedules and future **Cloud Tasks** retry backoff from the wait. The default `all` scope waits for all work.
- Background-event retries (such as Eventarc, Pub/Sub, and Firestore triggers) still block `awaitIdle` even under `scope: 'runnable'`. Inspect `retryWaiting` via `GET /v1/sessions/default/functions` and advance the virtual clock past the backoff deadline to release them.
- Due tasks blocked by rate or concurrency limits and active HTTP requests remain pending. Advance the applicable clock or wait for the active work; diagnostics identify the waiting phase and deadline.
- It does not wait for arbitrary user-created JavaScript timers.

See [idle scopes and task clocks](https://github.com/fireemu/fireemu/blob/main/docs/tasks-idle.md).

## Fixtures for Vitest and Playwright

After advancing the virtual clock, calling `resetState()` or `restore()` can rewind Firestore’s `readTime`. Not only active Firestore Web SDK `onSnapshot` listeners and persisted IndexedDB state, but also one-shot Web SDK reads (`getDoc`/`getDocs`) may stall because the client caches a future read time. Call `terminate()` and recreate the Firestore client (in Playwright, close the old `BrowserContext`, create a fresh one and call `await fireemu.wireBrowser(context)` before navigation; if you reuse the context, unsubscribe listeners, call `terminate()`, clear IndexedDB persistence, recreate the client and reload the pages).

Starting in Fireemu v0.69.0, the package includes integrations for both runners:

```ts
// Vitest
import { afterAll, beforeAll, beforeEach, test } from 'vitest';
import { useTestWorld } from 'fireemu/vitest';

const handle = useTestWorld({ services: ['firestore'] }, { beforeAll, beforeEach, afterAll });
test('uses a local Firestore listener', () => {
  if (!handle.world.endpoints.firestore) throw Error('Firestore is unavailable');
});
```

```ts
// Playwright
import { test as base } from '@playwright/test';
import { createFireemuFixtures, type FireemuPlaywrightTestFixtures, type FireemuPlaywrightWorkerFixtures } from 'fireemu/playwright';

export const test = base.extend<FireemuPlaywrightTestFixtures, FireemuPlaywrightWorkerFixtures>(createFireemuFixtures({ services: ['firestore'] }));
```

Vitest shares one world per suite and Playwright one per worker. Use sequential Vitest tests when sharing a world. Playwright tests should request the `fireemu` fixture so the reset runs. Both integrations default to `resetMode: 'state'` between tests. Choose `'restart'` for a fresh generation or `'none'` to keep state.

Create the world in a fixture, give each test its own named Admin SDK app, and delete the app at teardown. After `reset()`, delete the app, read `world.endpoints` again and create a new app. The default Admin app is cached process-wide and cannot be redirected to a world.

### Clear the inherited Firestore host

Firebase Admin's Firestore SDK gives `FIRESTORE_EMULATOR_HOST` precedence over `db.settings({ host })`. Run Vitest and Playwright directly, without wrapping the runner in an outer `fireemu exec`, and clear the inherited host once in the dedicated runner process before it starts workers. For example, on POSIX shells:

```sh
env -u FIRESTORE_EMULATOR_HOST npx vitest run
env -u FIRESTORE_EMULATOR_HOST npx playwright test
```

The fixture guards below fail before connecting if a worker still has that variable. Do not change the shared `process.env` from each test. When a test intentionally keeps an emulator host in its environment, run that test through `world.run()` so its child receives the world's endpoints.

### Fixture examples

```ts
// Vitest: test/world.ts
import { test as base } from 'vitest';
import { createTestWorld, type TestWorld } from 'fireemu/testing';
import { initializeApp, deleteApp, type App } from 'firebase-admin/app';
import { getFirestore, type Firestore } from 'firebase-admin/firestore';

function assertFirestoreHostIsNotInherited() {
  if ('FIRESTORE_EMULATOR_HOST' in process.env) {
    throw new Error('Start Vitest with FIRESTORE_EMULATOR_HOST cleared before workers start');
  }
}

export const test = base.extend<{ world: TestWorld; admin: { db: () => Firestore; reset: () => Promise<Firestore> } }>({
  world: async ({}, use) => {
    assertFirestoreHostIsNotInherited();
    const world = await createTestWorld({ services: ['auth', 'firestore'] });
    try {
      await use(world);
    } finally {
      await world.dispose();
    }
  },
  admin: async ({ world }, use) => {
    assertFirestoreHostIsNotInherited();
    let app: App | undefined;
    let db: Firestore;
    const connect = () => {
      const { host, port } = world.endpoints.firestore!;
      app = initializeApp({ projectId: world.projectId }, `world-${world.id}-${world.generation}`);
      db = getFirestore(app);
      db.settings({ host: `${host}:${port}`, ssl: false });
      return db;
    };
    connect();
    try {
      await use({
        db: () => db,
        reset: async () => {
          await deleteApp(app!);
          app = undefined;
          await world.reset();
          return connect();
        },
      });
    } finally {
      if (app) await deleteApp(app);
    }
  },
});
```

```ts
// Playwright: one world per worker, a clean generation and a new Admin app per test
import { test as base } from '@playwright/test';
import { createTestWorld, type TestWorld } from 'fireemu/testing';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getFirestore, type Firestore } from 'firebase-admin/firestore';

function assertFirestoreHostIsNotInherited() {
  if ('FIRESTORE_EMULATOR_HOST' in process.env) {
    throw new Error('Start Playwright with FIRESTORE_EMULATOR_HOST cleared before workers start');
  }
}

export const test = base.extend<{ db: Firestore }, { world: TestWorld }>({
  world: [
    async ({}, use) => {
      assertFirestoreHostIsNotInherited();
      const world = await createTestWorld({ services: ['auth', 'firestore'] });
      try {
        await use(world);
      } finally {
        await world.dispose();
      }
    },
    { scope: 'worker' },
  ],
  db: async ({ world }, use, testInfo) => {
    assertFirestoreHostIsNotInherited();
    await world.reset(); // endpoints below are read after the reset
    const { host, port } = world.endpoints.firestore!;
    const app = initializeApp({ projectId: world.projectId }, `test-${testInfo.testId}-${world.generation}`);
    const db = getFirestore(app);
    db.settings({ host: `${host}:${port}`, ssl: false });
    try {
      await use(db);
    } finally {
      await deleteApp(app);
    }
  },
});
```

Clients that read their emulator host from the environment, such as Admin Auth, cannot be pointed at a world through a named app: run that code with `world.run()`, which passes `world.environment` to the child process.

## Other languages (Python, Go, JVM, Swift, Dart)

In addition to `fireemu/testing` for JavaScript and TypeScript, Fireemu ships lightweight, zero-dependency Test World wrappers that launch an installed `fireemu` binary (resolved from `FIREEMU_BINARY_PATH` or `PATH`) and expose `resetState`, `rebaseline`, checkpoints, virtual clock controls, and `awaitIdle`:

| Language | Package / Directory | Distribution |
|---|---|---|
| **Python** | [`sdks/python/fireemu_testing`](https://github.com/fireemu/fireemu/tree/main/sdks/python/fireemu_testing) | `pip install fireemu-testing` (optional `[pytest]` extra) |
| **Go** | [`sdks/go/fireemu`](https://github.com/fireemu/fireemu/tree/main/sdks/go/fireemu) | `go get github.com/fireemu/fireemu/sdks/go/fireemu` |
| **JVM (Java / Kotlin)** | [`sdks/jvm`](https://github.com/fireemu/fireemu/tree/main/sdks/jvm) | Gradle / Maven (`io.github.fireemu:fireemu-testing`, includes JUnit 5 `FireemuExtension`) |
| **Swift** | [`sdks/swift`](https://github.com/fireemu/fireemu/tree/main/sdks/swift) | Swift Package Manager (`FireemuTesting`, `Foundation` only) |
| **Dart / Flutter** | [`sdks/dart`](https://github.com/fireemu/fireemu/tree/main/sdks/dart) | `fireemu_testing` (`dart:io` only) |

In Go, `World.FirestoreClientOptions()` uses `OwnerCredentials` to connect each `t.Parallel()` test to its own Firestore instance without changing process-wide environment variables.

In Swift 6, `@MainActor` callers can use `controlData()` on `TestWorld` and `ClonedTestWorld` to receive the response as `Data`, which conforms to `Sendable`.

To install the Python package from a source checkout before a release:

```sh
python -m pip install ./sdks/python/fireemu_testing
```

The Python package exports `TestWorld` as a context manager. Install the `pytest` extra and pass `-p fireemu_testing.pytest_plugin` to use the built-in `fireemu_world` (session) and `fireemu` (per-test state rewind) fixtures immediately, or customize options in `conftest.py`:

```python
# conftest.py
from fireemu_testing.pytest_plugin import make_pytest_fixtures

fireemu_world, fireemu = make_pytest_fixtures(
    services=("auth", "firestore", "storage"),
    clock_start="2026-03-01T08:31:00Z",
)
```

**Clock defaults across wrappers**

| Wrapper | Default clock | Pin a custom instant | Follow real time |
| --- | --- | --- | --- |
| JavaScript (`fireemu/testing`) | Pinned at `2026-01-01T00:00:00Z` | `clockStart: '2026-03-01T08:31:00Z'` | `config: { daemon: { clock: 'realtime' } }` |
| Python (`fireemu_testing`) | Pinned at `2026-01-01T00:00:00Z` | `clock_start="2026-03-01T08:31:00Z"` | `clock_start=None` |
| Go (`sdks/go/fireemu`) | Pinned at `2026-01-01T00:00:00Z` | `ClockStart: "2026-03-01T08:31:00Z"` | `RealtimeClock: true` |

Without an explicit `clock_start` / `ClockStart`, Python and Go leave the clock to the configuration file whenever the daemon loads one: a file named with `config_path` / `ConfigPath` or `--config` in `extra_args` / `ExtraArgs`, or the `fireemu.toml` or `fireemu.json` that `fireemu up` finds in the working directory (`cwd` / `WorkDir`). They check for that file with the same rules as the daemon: `--firebase-json` and `--no-config-discovery` turn automatic discovery off (a file named with `--config` still applies), a `fireemu.toml` the daemon cannot open is passed over for `fireemu.json`, and a working directory any user can write, or a candidate the daemon would skip as untrusted, leaves the pinned default in place. `clock_start=None` and `RealtimeClock: true` only drop the SDK's pin; a configuration file the daemon loads can still pin the clock.

The `awaitIdle` helpers of every wrapper wait for the daemon's answer for at least the requested `timeoutSeconds` plus five seconds, even when the request timeout is shorter; the request timeout still applies to every other control call.
## TypeScript

`fireemu/testing` and `fireemu/control` ship type declarations for strict `NodeNext` and bundler module resolution; import the subpaths directly, with no separate types package.

```ts
import { withTestWorld, type TestWorldOptions } from 'fireemu/testing';
import { createControlClient } from 'fireemu/control';

const options = { services: ['auth', 'firestore'] as const } satisfies TestWorldOptions;
const projectId: string = await withTestWorld(options, (world) => world.projectId);

const client = createControlClient({ origin: 'http://127.0.0.1:9000', token: 'your-control-token' });
const response: unknown = await client.request('GET', 'sessions/default');
```

- A misspelled service name, an unsupported clock mode or an unknown option is a compile error.
- World and client properties are readonly, `uiUrl` is `string | undefined`, and each service endpoint is optional because only the selected services start.
- Generic control requests resolve to `unknown`: narrow the response before reading fields.
- The types do not prove runtime limits (for example, `runDue` needs an integer budget from 1 through 10000); the helper checks those when it runs.

See the [test worlds guide](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#typescript-consumers) for the details.

## Inspect a world in the UI

The UI is disabled by default. To inspect a world in the debug UI, pass `ui: true` to `createTestWorld()` and open `world.uiUrl`.

- Each enabled world receives its own loopback port and shares its live Firestore, Auth, Storage and Functions state.
- Keep the world alive while inspecting it; `dispose()` also stops its UI.
- After `reset()`, read `world.uiUrl` again and reopen the page.

See [test worlds](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#inspect-a-world-in-the-ui) for an interactive example.

## Export and import

Enable `hub: true` to export a test world and import its data into a fresh one; see [Export independent test worlds](../data/#export-independent-test-worlds).

## Inject faults

`world.faults` makes chosen Firestore, Storage and Functions operations fail, slow down or repeat, so a test can exercise retry and error handling:

```ts
await world.faults.set([
  { match: { operation: 'firestore.commit', nth: 1 }, action: { type: 'returnError', code: 'ABORTED' } },
]);
// Run the code under test, then check that the fault fired.
const { fired } = await world.faults.get();
await world.faults.clear();
```

See the [fault injection guide](https://github.com/fireemu/fireemu/blob/main/docs/fault-injection.md) for the operations, match keys and actions.

## Snapshot cost

A world copies Functions sources, dependency links and `NODE_PATH` roots only when it loads Functions: `services` omitted (the default selection includes Functions when the configuration names a source or manifest), or listing `functions` or `functions:<codebase>`.

A selection such as `['auth', 'firestore']` skips all of it and removes the Functions section from the snapshotted configuration. Auth blocking functions and event-triggered functions run in the Functions service, so select `functions` to use them.

`world.snapshotStats` reports what each copy cost:

- `initial` is the one-time copy of your inputs.
- Each `generations` entry is the copy that started a generation (creation and every `reset()`).
- Each has `files`, `directories`, `symlinks`, `bytes`, `method` (`copy`, `clone` or `mixed`) and `elapsedMs`.

Set `FIREEMU_TEST_WORLD_STATS=1` to print one line per copy to stderr.

```js
const { initial, generations } = world.snapshotStats;
console.log(initial.functions, initial.files, initial.elapsedMs, generations.at(-1).method);
```

Generation copies use copy-on-write where the platform supports it (macOS `cp -c` on APFS; reflinks on Linux file systems that allow them) and a plain copy otherwise; each generation owns its bytes either way. For large Functions dependency trees (`node_modules`, `venv`, `.venv`), pass `functionsSnapshotMode: 'symlink-deps'` to copy Functions source files while symlinking dependency directories instead of duplicating them; dependencies are then shared with your workspace and must remain installed while the world runs. `functionsSnapshotMode: 'in-place'` copies neither. The default `'copy'` mode prints one warning when the copy exceeds 5,000 files, 100 MiB or 2 seconds. See [Functions snapshot modes](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#choose-a-functions-snapshot-mode) for the trade-offs and [what a snapshot copies](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#what-a-snapshot-copies-and-what-it-costs).

## Snapshots and timeouts

| Option | Bounds | Default |
| --- | --- | --- |
| `snapshotTimeoutMs` | The initial input snapshot and first generation preparation together, and each reset preparation separately. Accepts integers from 1 through 2,147,483,647. | 60,000 ms |
| `startupTimeoutMs` | Daemon readiness after preparation. | 60,000 ms |

- Timeout or cancellation stops file copying, waits for active copies to settle and cleans up partial snapshots, including read-only copied directories.
- Configuration files must resolve to regular files. Copied trees can contain directories, regular files and supported dependency links, but other filesystem types are refused.
- If preparation times out, narrow unused dependencies or raise `snapshotTimeoutMs`; raising the readiness timeout does not help.
- Reset retires the previous generation first, so a failed preparation does not keep the old daemon running.

### Dependency snapshots and global NODE_PATH

Functions worlds snapshot local sources and dependencies so caller edits do not affect reset. Ambient `NODE_PATH` is cleared by default (since v0.27.0), while ordinary parent environment variables stay inherited. Local sources and ancestor `node_modules` are still snapshotted.

- To retain globals, pass `env: { ...process.env }`, or supply a narrowed `env.NODE_PATH` with only the directories you need. An environment object containing `NODE_PATH` is an opt-in even when constructed with a spread.
- `nodePathExcludes` omits exact unused package names, including scoped names, before following their links. Required dependency failures are still errors.
- Before v0.27.0, worlds also copied inherited `NODE_PATH` directories, including linked global development repositories, so an unused linked repository could slow startup or fail copying before tests began. On those versions, pass `env: { ...process.env, NODE_PATH: '' }` for local-only dependencies.

See [dependency snapshot limits](https://github.com/fireemu/fireemu/blob/main/docs/test-worlds.md#create-parallel-worlds).

## Related

- [Time and scheduled functions](../time/)
- [Export and import data](../data/#export-independent-test-worlds)
- [Emulator UI](../ui/)
- [Cloud Functions](../../products/functions/)
