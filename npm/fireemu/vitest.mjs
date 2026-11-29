// Official Vitest lifecycle integration for fireemu Test Worlds.
import { createTestWorld } from './testing.mjs';

const VALID_RESET_MODES = new Set(['state', 'restart', 'none']);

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
  throw Error(
    'fireemu/vitest requires Vitest lifecycle hooks (enable `test.globals: true` or pass `{ beforeAll, beforeEach, afterAll }` as the second argument)',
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

  lifecycle.beforeAll(async () => {
    instance = await createTestWorld({
      ...worldOptions,
      ...(startupTimeoutMs !== undefined ? { startupTimeoutMs } : {}),
    });
    if (injectEnv) {
      restoreEnv = instance.injectEnv();
    }
    needsReset = false;
  }, startupTimeoutMs ?? 60_000);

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
  });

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
