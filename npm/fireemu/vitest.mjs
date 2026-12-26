// Official Vitest lifecycle integration for fireemu Test Worlds.
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createTestWorld } from './testing.mjs';

const VALID_RESET_MODES = new Set(['state', 'restart', 'none']);

function extractHooks(mod) {
  if (
    mod
    && typeof mod.beforeAll === 'function'
    && typeof mod.beforeEach === 'function'
    && typeof mod.afterAll === 'function'
  ) {
    return {
      beforeAll: mod.beforeAll,
      beforeEach: mod.beforeEach,
      afterAll: mod.afterAll,
      ...(typeof mod.afterEach === 'function' ? { afterEach: mod.afterEach } : {}),
    };
  }
  return undefined;
}

function resolveVitestEntry(pkg) {
  const rootExport = pkg?.exports?.['.'] ?? pkg?.exports;
  if (typeof rootExport === 'string') return rootExport;
  if (rootExport && typeof rootExport === 'object') {
    for (const key of ['import', 'node', 'default']) {
      const target = rootExport[key];
      if (typeof target === 'string') return target;
      if (target && typeof target === 'object' && typeof target.default === 'string') {
        return target.default;
      }
    }
  }
  return pkg?.module ?? pkg?.main;
}

async function loadVitestFromCwd() {
  let dir = resolve(process.cwd());
  for (;;) {
    const pkgDir = join(dir, 'node_modules', 'vitest');
    try {
      const pkg = JSON.parse(await readFile(join(pkgDir, 'package.json'), 'utf8'));
      const entry = resolveVitestEntry(pkg);
      if (typeof entry === 'string') {
        const mod = await import(pathToFileURL(resolve(pkgDir, entry)).href);
        const hooks = extractHooks(mod);
        if (hooks) return hooks;
      }
    } catch {}
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

let cachedVitestHooks;
try {
  cachedVitestHooks = extractHooks(await import('vitest'));
} catch {}
if (!cachedVitestHooks) {
  cachedVitestHooks = await loadVitestFromCwd();
}

function resolveHooks(explicitHooks) {
  if (explicitHooks) return explicitHooks;
  const g = globalThis;
  if (typeof g.beforeAll === 'function' && typeof g.beforeEach === 'function' && typeof g.afterAll === 'function') {
    return {
      beforeAll: g.beforeAll,
      beforeEach: g.beforeEach,
      afterAll: g.afterAll,
      ...(typeof g.afterEach === 'function' ? { afterEach: g.afterEach } : {}),
    };
  }
  if (cachedVitestHooks) return cachedVitestHooks;
  throw Error(
    'fireemu/vitest requires Vitest lifecycle hooks (install `vitest`, enable `test.globals: true`, or pass `{ beforeAll, beforeEach, afterAll }` as the second argument)',
  );
}

/**
 * Registers `beforeAll`, `beforeEach`, and `afterAll` hooks to manage a shared `TestWorld`
 * for a Vitest suite. Defaults to fast in-memory state rewind (`resetMode: 'state'`) before
 * each test after the first.
 */
export function useTestWorld(options = {}, hooks) {
  const {
    resetMode = 'state',
    dumpDiagnosticsOnFailure = false,
    injectEnv = false,
    startupTimeoutMs,
    ...worldOptions
  } = options;
  if (!VALID_RESET_MODES.has(resetMode)) {
    throw TypeError('resetMode must be "state", "restart", or "none"');
  }
  if (typeof dumpDiagnosticsOnFailure !== 'boolean') {
    throw TypeError('dumpDiagnosticsOnFailure must be a boolean');
  }
  if (typeof injectEnv !== 'boolean') {
    throw TypeError('injectEnv must be a boolean');
  }
  const lifecycle = resolveHooks(hooks);
  let instance;
  let startup;
  let disposed = false;
  let lateDisposal;
  const teardownTimeoutMs = (startupTimeoutMs ?? 60_000) + (worldOptions.shutdownTimeoutMs ?? 5_000) + 6_000;
  let needsReset = false;
  let restoreEnv;
  let diagDeadLetterOffset = 0;
  let diagLogOffset = 0;

  const captureDiagnosticOffsets = async () => {
    if (!dumpDiagnosticsOnFailure || !instance) return;
    const [history, logData] = await Promise.all([
      instance.functions.invocations().catch(() => null),
      instance.logs().catch(() => null),
    ]);
    diagDeadLetterOffset = Array.isArray(history?.deadLetters) ? history.deadLetters.length : 0;
    diagLogOffset = Array.isArray(logData?.lines) ? logData.lines.length : 0;
  };

  lifecycle.beforeAll(() => {
    startup = start();
    return startup;
  }, startupTimeoutMs ?? 60_000);

  async function start() {
    const world = await createTestWorld({
      ...worldOptions,
      ...(startupTimeoutMs !== undefined ? { startupTimeoutMs } : {}),
    });
    if (disposed) {
      lateDisposal = world.dispose();
      return;
    }
    instance = world;
    if (injectEnv) {
      restoreEnv = instance.injectEnv();
    }
    needsReset = false;
  }

  if (resetMode !== 'none') {
    lifecycle.beforeEach(async context => {
      if (context?.task?.concurrent) {
        throw Error('fireemu/vitest reset requires sequential tests; use test.sequential or give each concurrent test its own world');
      }
      if (!instance) return;
      if (!needsReset) {
        needsReset = true;
        await captureDiagnosticOffsets();
        return;
      }
      if (resetMode === 'state') {
        await instance.resetState();
      } else {
        await instance.reset({ mode: 'restart' });
      }
      await captureDiagnosticOffsets();
    }, Math.max(startupTimeoutMs ?? 60_000, worldOptions.requestTimeoutMs ?? 80_000));
  }

  if (dumpDiagnosticsOnFailure && typeof lifecycle.afterEach === 'function') {
    lifecycle.afterEach(async ({ task } = {}) => {
      if (task?.result?.state !== 'fail' || !instance) return;
      try {
        const [history, logData] = await Promise.all([
          instance.functions.invocations().catch(() => null),
          instance.logs().catch(() => null),
        ]);
        const allDeadLetters = Array.isArray(history?.deadLetters) ? history.deadLetters : [];
        const allLines = Array.isArray(logData?.lines) ? logData.lines : [];
        const deadLetters = allDeadLetters.slice(diagDeadLetterOffset);
        const lines = allLines.slice(diagLogOffset).slice(-20);
        if (deadLetters.length > 0 || lines.length > 0) {
          console.error(
            `[fireemu/vitest] diagnostics for failed test "${task?.name ?? 'unknown'}":`,
            JSON.stringify({ deadLetters, recentLogs: lines }, null, 2),
          );
        }
      } catch {}
    });
  }

  lifecycle.afterAll(async () => {
    disposed = true;
    // A hook timeout does not cancel createTestWorld. beforeAll reports startup errors.
    await startup?.catch(() => {});
    startup = undefined;
    await lateDisposal;
    const active = instance;
    const undoEnv = restoreEnv;
    instance = undefined;
    restoreEnv = undefined;
    needsReset = false;
    try {
      if (active) await active.dispose();
    } finally {
      undoEnv?.();
    }
  }, teardownTimeoutMs);

  const requireWorld = () => {
    if (!instance) throw Error('fireemu TestWorld is not initialized yet (access it inside a test or hook)');
    return instance;
  };

  return Object.freeze({
    get world() { return requireWorld(); },
    get clock() { return requireWorld().clock; },
    get sdkConfig() { return requireWorld().sdkConfig; },
    awaitIdle: idleOptions => requireWorld().awaitIdle(idleOptions),
    resetState: () => requireWorld().resetState(),
    rebaseline: checkpointOptions => requireWorld().rebaseline(checkpointOptions),
    reset: resetOptions => requireWorld().reset(resetOptions),
    checkpoint: (name, checkpointOptions) => requireWorld().checkpoint(name, checkpointOptions),
    restore: name => requireWorld().restore(name),
    deleteCheckpoint: name => requireWorld().deleteCheckpoint(name),
  });
}
