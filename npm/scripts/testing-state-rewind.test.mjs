import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import test from 'node:test';

import { createTestWorld } from '../fireemu/testing.mjs';
import { useTestWorld } from '../fireemu/vitest.mjs';
import { createFireemuFixtures } from '../fireemu/playwright.mjs';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const binaryPath = process.env.FIREEMU_TEST_BINARY ?? join(repoRoot, 'target', 'debug', 'fireemu');
const hasBinary = existsSync(binaryPath);

test('vitest integration validates options and runs lifecycle hooks with state rewind', async () => {
  assert.throws(() => useTestWorld({ resetMode: 'invalid' }, { beforeAll() {}, beforeEach() {}, afterAll() {} }), TypeError);

  if (!hasBinary) return;
  const hooks = { beforeAll: [], beforeEach: [], afterAll: [] };
  const handle = useTestWorld(
    { binaryPath, services: ['firestore', 'pubsub'], resetMode: 'state' },
    {
      beforeAll(fn) { hooks.beforeAll.push(fn); },
      beforeEach(fn) { hooks.beforeEach.push(fn); },
      afterAll(fn) { hooks.afterAll.push(fn); },
    },
  );
  assert.throws(() => handle.world, /not initialized/);
  for (const fn of hooks.beforeAll) await fn();
  try {
    assert.equal(handle.world.generation, 1);
    await assert.rejects(hooks.beforeEach[0]({ task: { concurrent: true } }), /requires sequential tests/);
    const baseClock = (await handle.world.clock.get()).clock.clock;
    for (const fn of hooks.beforeEach) await fn();
    await handle.world.clock.advance(60_000);
    assert.notEqual((await handle.world.clock.get()).clock.clock, baseClock);

    // Second beforeEach triggers state rewind without restarting the daemon.
    for (const fn of hooks.beforeEach) await fn();
    assert.equal(handle.world.generation, 1);
    assert.equal((await handle.world.clock.get()).clock.clock, baseClock);
  } finally {
    for (const fn of hooks.afterAll) await fn();
  }
});

test('playwright fixture factory manages worker-scoped world and test-scoped state rewind', async () => {
  assert.throws(() => createFireemuFixtures({ resetMode: 'bad' }), TypeError);
  if (!hasBinary) return;

  const fixtures = createFireemuFixtures({ binaryPath, services: ['firestore'], resetMode: 'state' });
  const [workerFn, meta] = fixtures.fireemuWorld;
  assert.equal(meta.scope, 'worker');

  let disposedWorld;
  await workerFn({}, async world => {
    disposedWorld = world;
    let baseClock;
    await fixtures.fireemu({ fireemuWorld: world }, async w => {
      assert.equal(w.generation, 1);
      baseClock = (await w.clock.get()).clock.clock;
      await w.clock.advance(30_000);
    });
    await fixtures.fireemu({ fireemuWorld: world }, async w => {
      assert.equal(w.generation, 1);
      assert.equal((await w.clock.get()).clock.clock, baseClock);
    });
  });
  assert.throws(() => disposedWorld.endpoints, /disposed/);
});

test('world.resetState, checkpoints, appcheck endpoint, and Symbol.asyncDispose work end-to-end', async () => {
  if (!hasBinary) return;

  const world = await createTestWorld({
    binaryPath,
    services: ['firestore', 'pubsub', 'appcheck'],
  });
  try {
    assert.equal(world.generation, 1);
    assert.ok(world.endpoints.appcheck?.port > 0, 'endpoints.appcheck should be exposed');
    assert.equal(typeof world[Symbol.asyncDispose], 'function');

    const baseClock = (await world.clock.get()).clock.clock;
    await world.clock.advance(10_000);
    const cp1 = await world.checkpoint();
    assert.match(cp1, /^cp-\d+-[0-9a-f]{8}$/);
    assert.throws(() => world.snapshots.create('__fireemu_baseline__'), TypeError);
    assert.throws(() => world.snapshots.delete('__fireemu_baseline__'), TypeError);
    await assert.rejects(world.checkpoint('..'), TypeError);
    assert.throws(() => world.snapshots.create('.'), TypeError);
    const listed = await world.snapshots.list();
    assert.ok(!listed.snapshots.some(s => s.name === '__fireemu_baseline__'));
    const cp1Clock = (await world.clock.get()).clock.clock;

    await world.clock.advance(20_000);
    assert.notEqual((await world.clock.get()).clock.clock, cp1Clock);

    // Restore named checkpoint
    await world.restore(cp1);
    assert.equal(world.generation, 1);
    assert.equal((await world.clock.get()).clock.clock, cp1Clock);

    // Delete checkpoint and reset back to startup baseline
    await world.deleteCheckpoint(cp1);
    await world.reset({ mode: 'state' });
    assert.equal(world.generation, 1);
    assert.equal((await world.clock.get()).clock.clock, baseClock);

    // Measure 10 consecutive in-memory state resets
    const t0 = performance.now();
    for (let i = 0; i < 10; i++) {
      await world.resetState();
    }
    const avgMs = (performance.now() - t0) / 10;
    assert.equal(world.generation, 1);
    assert.ok(avgMs < 500, `expected fast in-memory state rewind, got avg ${avgMs.toFixed(2)}ms`);

    assert.throws(() => world.reset({ mode: 'bogus' }), TypeError);
  } finally {
    await world[Symbol.asyncDispose]();
  }
  assert.throws(() => world.endpoints, /disposed/);
});

for (const startRunning of [false, true]) {
  test(`state rewind restores the clock's captured running mode (${startRunning})`, { skip: !hasBinary }, async () => {
    const world = await createTestWorld({
      binaryPath,
      services: ['firestore'],
      config: { schemaVersion: 1, daemon: { clock: startRunning ? 'realtime' : 'frozen' } },
    });
    try {
      const running = async () => (await world.clock.get()).clock.running;
      assert.equal(await running(), startRunning);
      const checkpoint = await world.checkpoint();
      const changeMode = () => world.control('POST', `/v1/sessions/default/clock:${startRunning ? 'freeze' : 'resume'}`, {});
      await changeMode();
      assert.equal(await running(), !startRunning);
      await world.resetState();
      assert.equal(await running(), startRunning);
      await changeMode();
      await world.restore(checkpoint);
      assert.equal(await running(), startRunning);
    } finally {
      await world.dispose();
    }
  });
}

test('vitest injectEnv, clock, and sdkConfig helpers inject and cleanly restore process.env', { skip: !hasBinary }, async () => {
  assert.throws(() => useTestWorld({ injectEnv: 'yes' }, { beforeAll() {}, beforeEach() {}, afterAll() {} }), TypeError);

  const prevFirestore = process.env.FIRESTORE_EMULATOR_HOST;
  const sentinelKey = 'FIRESTORE_EMULATOR_HOST';
  process.env[sentinelKey] = '127.0.0.1:9999';
  const prevAuth = process.env.FIREBASE_AUTH_EMULATOR_HOST;
  delete process.env.FIREBASE_AUTH_EMULATOR_HOST;

  const hooks = { beforeAll: [], beforeEach: [], afterAll: [] };
  const handle = useTestWorld(
    { binaryPath, services: ['firestore', 'auth'], resetMode: 'state', injectEnv: true, projectId: 'demo-inject-test' },
    {
      beforeAll(fn) { hooks.beforeAll.push(fn); },
      beforeEach(fn) { hooks.beforeEach.push(fn); },
      afterAll(fn) { hooks.afterAll.push(fn); },
    },
  );
  try {
    for (const fn of hooks.beforeAll) await fn();
    assert.equal(process.env.FIRESTORE_EMULATOR_HOST, handle.world.environment.FIRESTORE_EMULATOR_HOST);
    assert.equal(process.env.FIREBASE_AUTH_EMULATOR_HOST, handle.world.environment.FIREBASE_AUTH_EMULATOR_HOST);
    assert.equal(handle.sdkConfig.projectId, 'demo-inject-test');
    assert.equal(handle.sdkConfig.storageBucket, 'demo-inject-test.appspot.com');
    assert.equal(typeof handle.clock.advanceAndSettle, 'function');

    // Direct injectEnv on a custom target + idempotent restore + Symbol.dispose + unselected var cleared
    const customTarget = {
      FIRESTORE_EMULATOR_HOST: 'orig',
      PUBSUB_EMULATOR_HOST: 'stale-pubsub:8085',
    };
    const restore = handle.world.injectEnv(customTarget);
    assert.equal(customTarget.FIRESTORE_EMULATOR_HOST, handle.world.environment.FIRESTORE_EMULATOR_HOST);
    assert.equal('PUBSUB_EMULATOR_HOST' in customTarget, false);

    // Explicit restart reset refreshes all active injected targets (both process.env and customTarget)
    const oldFirestore = process.env.FIRESTORE_EMULATOR_HOST;
    await handle.reset({ mode: 'restart' });
    assert.equal(handle.world.generation, 2);
    assert.equal(process.env.FIRESTORE_EMULATOR_HOST, handle.world.environment.FIRESTORE_EMULATOR_HOST);
    assert.equal(customTarget.FIRESTORE_EMULATOR_HOST, handle.world.environment.FIRESTORE_EMULATOR_HOST);
    assert.notEqual(process.env.FIRESTORE_EMULATOR_HOST, oldFirestore);

    restore[Symbol.dispose]();
    restore();
    assert.equal(customTarget.FIRESTORE_EMULATOR_HOST, 'orig');
    assert.equal(customTarget.PUBSUB_EMULATOR_HOST, 'stale-pubsub:8085');
    assert.equal('FIREBASE_AUTH_EMULATOR_HOST' in customTarget, false);
  } finally {
    for (const fn of hooks.afterAll) await fn();
    assert.equal(process.env[sentinelKey], '127.0.0.1:9999');
    assert.equal('FIREBASE_AUTH_EMULATOR_HOST' in process.env, false);
    if (prevFirestore === undefined) delete process.env[sentinelKey];
    else process.env[sentinelKey] = prevFirestore;
    if (prevAuth !== undefined) process.env.FIREBASE_AUTH_EMULATOR_HOST = prevAuth;
  }
});

test('world.rebaseline recaptures the baseline snapshot so resetState preserves post-setup state', async () => {
  if (!hasBinary) return;
  const world = await createTestWorld({
    binaryPath,
    services: ['firestore'],
    clockStart: '2026-01-01T00:00:00Z',
  });
  try {
    await world.clock.advance(120_000);
    const rebaselinedClock = (await world.clock.get()).clock.clock;
    await world.rebaseline();

    await world.clock.advance(60_000);
    assert.notEqual((await world.clock.get()).clock.clock, rebaselinedClock);

    await world.resetState();
    assert.equal((await world.clock.get()).clock.clock, rebaselinedClock);
  } finally {
    await world.dispose();
  }
});

test('fireemu/vitest auto-resolves ESM-only vitest hooks without globals: true', async t => {
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const { mkdtemp, mkdir, writeFile, rm, symlink } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { pathToFileURL } = await import('node:url');

  const execFileAsync = promisify(execFile);
  const root = await mkdtemp(join(tmpdir(), 'fireemu-vitest-esm-'));
  t.after(() => rm(root, { recursive: true, force: true }));

  await mkdir(join(root, 'node_modules', 'vitest'), { recursive: true });
  await writeFile(
    join(root, 'node_modules', 'vitest', 'package.json'),
    JSON.stringify({ name: 'vitest', type: 'module', exports: { '.': { import: './index.mjs' } } }),
  );
  await writeFile(
    join(root, 'node_modules', 'vitest', 'index.mjs'),
    'export const calls = []; export function beforeAll(fn){calls.push("beforeAll");} export function beforeEach(fn){calls.push("beforeEach");} export function afterAll(fn){calls.push("afterAll");}\n',
  );
  await symlink(join(repoRoot, 'npm', 'fireemu'), join(root, 'node_modules', 'fireemu'), 'dir');

  const script = join(root, 'check.mjs');
  await writeFile(
    script,
    `import { calls } from 'vitest';
import { useTestWorld } from 'fireemu/vitest';
useTestWorld({});
console.log(JSON.stringify(calls));
`,
  );
  const { stdout } = await execFileAsync(process.execPath, [script], { cwd: root });
  assert.deepEqual(JSON.parse(stdout.trim()), ['beforeAll', 'beforeEach', 'afterAll']);
});

test('an inline config without schemaVersion starts a world with its fireemu settings', { skip: !hasBinary }, async () => {
  const config = { firestore: { missingIndexes: 'report' } };
  const world = await createTestWorld({ binaryPath, services: ['firestore'], config });
  try {
    assert.equal((await world.clock.get()).session, 'default');
    assert.deepEqual(config, { firestore: { missingIndexes: 'report' } });
  } finally {
    await world.dispose();
  }
});

const commit = async (world, id) => (await fetch(
  `${world.endpoints.firestore.url}/v1/projects/${world.projectId}/databases/(default)/documents/items?documentId=${id}`,
  { method: 'POST', headers: { authorization: 'Bearer owner', 'content-type': 'application/json' }, body: '{"fields":{}}' },
)).status;

test('world.faults installs, reports and clears a plan, and state rewinds restore the captured one', { skip: !hasBinary }, async () => {
  const world = await createTestWorld({ binaryPath, services: ['firestore'] });
  try {
    const empty = { session: 'default', plan: null, fired: [], droppedFired: 0, counters: {} };
    assert.deepEqual(await world.faults.get(), empty);
    const rules = [{ match: { operation: 'firestore.commit', nth: 2 }, action: { type: 'returnError', code: 'ABORTED' } }];
    assert.deepEqual(await world.faults.set(rules), { session: 'default', installed: true, rules: 1 });
    assert.deepEqual([await commit(world, 'one'), await commit(world, 'two'), await commit(world, 'three')], [200, 409, 200]);
    const report = await world.faults.get();
    assert.deepEqual(report, {
      session: 'default',
      plan: { seed: 0, rules: [{ match: { operation: 'firestore.commit', nth: 2, function: null, eventType: null }, action: { type: 'returnError', code: 'ABORTED' } }] },
      fired: [{ operation: 'firestore.commit', occurrence: 2, functionOccurrence: null, function: null, action: 'returnError ABORTED' }],
      droppedFired: 0,
      counters: { 'firestore.commit': 3 },
    });

    await assert.rejects(world.faults.set([{ match: { operation: 'firestore.read' }, action: { type: 'duplicate', count: 1 } }]), error => {
      assert.equal(error.status, 400);
      assert.match(error.message, /rules\[0\].*action does not apply to operation/);
      return true;
    });
    assert.deepEqual(await world.faults.get(), report, 'a refused plan keeps the installed one');

    // A checkpoint captures the plan with its counters.
    await world.faults.set(rules);
    assert.equal(await commit(world, 'four'), 200);
    const checkpoint = await world.checkpoint();
    await world.faults.clear();
    assert.deepEqual(await world.faults.get(), empty);
    await world.restore(checkpoint);
    assert.deepEqual((await world.faults.get()).counters, { 'firestore.commit': 1 });
    assert.equal(await commit(world, 'five'), 409);

    // The startup baseline has no plan until rebaseline() captures one.
    await world.resetState();
    assert.deepEqual(await world.faults.get(), empty);
    await world.faults.set(rules);
    await world.rebaseline();
    await world.faults.clear();
    await world.resetState();
    assert.equal((await world.faults.get()).plan.rules.length, 1);
    await world.reset();
    assert.deepEqual(await world.faults.get(), empty);
  } finally {
    await world.dispose();
  }
});

test('a delay fault moves the virtual clock instead of waiting', { skip: !hasBinary }, async () => {
  const world = await createTestWorld({ binaryPath, services: ['firestore'], clockStart: '2026-01-01T00:00:00Z' });
  try {
    await world.faults.set([{ match: { operation: 'firestore.commit', nth: 1 }, action: { type: 'delay', seconds: 90 } }]);
    const response = await fetch(
      `${world.endpoints.firestore.url}/v1/projects/${world.projectId}/databases/(default)/documents/items?documentId=delayed`,
      { method: 'POST', headers: { authorization: 'Bearer owner', 'content-type': 'application/json' }, body: '{"fields":{}}' },
    );
    assert.equal(response.status, 200);
    const { fired } = await world.faults.get();
    assert.equal(fired.length, 1);
    assert.equal(fired[0].before, '2026-01-01T00:00:00Z');
    assert.equal(fired[0].after, '2026-01-01T00:01:30Z');
    assert.equal((await response.json()).updateTime, fired[0].after);
    assert.equal((await world.clock.now()).toISOString(), '2026-01-01T00:01:30.000Z');
  } finally {
    await world.dispose();
  }
});

// The table of docs/fault-injection.md and the FaultRule type state these pairs.
test('the daemon accepts exactly the documented operation and action pairs', { skip: !hasBinary }, async () => {
  const common = ['returnError', 'delay', 'timeout', 'dropConnection'];
  const allowed = {
    'firestore.commit': [...common, 'transactionConflict'],
    'firestore.read': common,
    'firestore.beginTransaction': common,
    'storage.upload': [...common, 'transactionConflict'],
    'storage.read': common,
    'storage.delete': common,
    'storage.list': common,
    'storage.request': common,
    'functions.invoke': [...common, 'crashRunner', 'deadLetter'],
    'functions.deliver': ['duplicate'],
  };
  const actions = [
    { type: 'returnError', code: 'UNAVAILABLE' }, { type: 'delay', seconds: 1 }, { type: 'timeout' }, { type: 'dropConnection' },
    { type: 'transactionConflict' }, { type: 'crashRunner' }, { type: 'deadLetter' }, { type: 'duplicate', count: 1 },
  ];
  const world = await createTestWorld({ binaryPath, services: ['firestore'] });
  try {
    for (const [operation, types] of Object.entries(allowed)) {
      for (const action of actions) {
        const accepted = await world.faults.set([{ match: { operation }, action }]).then(() => true, error => {
          assert.equal(error.status, 400, error.message);
          return false;
        });
        assert.equal(accepted, types.includes(action.type), `${operation} with ${action.type}`);
      }
    }
  } finally {
    await world.dispose();
  }
});

test('vitest teardown waits for late startup without injecting the environment', async t => {
  const { copyFile, mkdtemp, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { pathToFileURL } = await import('node:url');
  const root = await mkdtemp(join(tmpdir(), 'fireemu-late-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await copyFile(new URL('../fireemu/vitest.mjs', import.meta.url), join(root, 'vitest.mjs'));
  await writeFile(join(root, 'testing.mjs'), `
    export const calls = [];
    export async function createTestWorld() {
      await new Promise(resolve => setImmediate(resolve));
      return {
        injectEnv() { process.env.FIREEMU_LATE_TEST = 'injected'; return () => delete process.env.FIREEMU_LATE_TEST; },
        async dispose() { calls.push(process.env.FIREEMU_LATE_TEST); },
      };
    }`);
  const { useTestWorld } = await import(pathToFileURL(join(root, 'vitest.mjs')));
  const { calls } = await import(pathToFileURL(join(root, 'testing.mjs')));
  let start, stop, timeout;
  const handle = useTestWorld({ injectEnv: true }, {
    beforeAll(fn) { start = fn; }, beforeEach() {}, afterAll(fn, ms) { stop = fn; timeout = ms; },
  });
  const previous = process.env.FIREEMU_LATE_TEST;
  const pending = start();
  await stop();
  await pending;
  assert.deepEqual(calls, [previous]);
  assert.equal(process.env.FIREEMU_LATE_TEST, previous);
  assert.ok(timeout >= 65_000);
  assert.throws(() => handle.world, /not initialized/);
});
