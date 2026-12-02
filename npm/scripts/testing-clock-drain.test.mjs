import assert from 'node:assert/strict';
import http from 'node:http';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createTestWorld } from '../fireemu/testing.mjs';

async function startMockClockWorld(t, initialTasksMs) {
  const tasks = initialTasksMs.map((dueAtMs, i) => ({ id: i, dueAtMs, fired: false }));
  let nowMs = Date.parse('2026-01-01T00:00:00Z');
  let advanceCalls = 0;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? JSON.parse(raw) : {};
      const send = (status, obj) => {
        const buf = Buffer.from(JSON.stringify(obj));
        res.writeHead(status, { 'content-type': 'application/json', 'content-length': buf.length });
        res.end(buf);
      };
      if (req.url === '/health/ready') return send(200, { ready: true });
      if (req.url === '/v1/sessions/default') {
        return send(200, { clock: { clock: new Date(nowMs).toISOString(), frozen: true } });
      }
      if (req.url === '/v1/sessions/default/clock:advance') {
        advanceCalls += 1;
        const deltaMs = Number(body.millis ?? 0) + Number(body.seconds ?? 0) * 1000;
        nowMs += deltaMs;
        for (const task of tasks) {
          if (!task.fired && task.dueAtMs <= nowMs) task.fired = true;
        }
        return send(200, { clock: { clock: new Date(nowMs).toISOString(), frozen: true } });
      }
      if (req.url === '/v1/sessions/default:awaitIdle' || req.url === '/v1/sessions/default/functions:awaitIdle') {
        const pending = tasks.filter(tk => !tk.fired);
        if (pending.length === 0) return send(200, { idle: true });
        if (body.scope === 'runnable') {
          const runnable = pending.filter(tk => tk.dueAtMs <= nowMs);
          if (runnable.length === 0) return send(200, { idle: true });
        }
        const waits = pending.map(tk => Math.max(0, tk.dueAtMs - nowMs));
        const minWait = Math.min(...waits);
        return send(504, {
          error: {
            message: 'timeout',
            status: {
              running: 0,
              pending: 0,
              tasksInFlight: 0,
              tasks: {
                runnable: 0,
                excluded: pending.length,
                nextEligibleMillis: String(minWait),
                waiting: pending.slice(0, 32).map(tk => ({
                  queue: 'q',
                  function: 'q',
                  reason: 'scheduleTime',
                  excluded: true,
                  scheduleTime: new Date(tk.dueAtMs).toISOString(),
                  waitMillis: null,
                })),
              },
            },
          },
        });
      }
      return send(200, { ok: true });
    });
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  t.after(() => server.close());

  const dir = await mkdtemp(join(tmpdir(), 'fireemu-drain-mock-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const bin = join(dir, 'mock-fireemu');
  const script = `#!/bin/sh
ready=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--ready-file" ]; then ready="$2"; shift 2; continue; fi
  shift
done
printf '{"schemaVersion":1,"pid":%s,"projectId":"demo-drain","controlUrl":"http://127.0.0.1:%s","controlToken":"tok","environment":{}}' "$$" "${port}" > "$ready"
cat >/dev/null
`;
  await writeFile(bin, script, 'utf8');
  await chmod(bin, 0o755);

  const world = await createTestWorld({
    binaryPath: bin,
    projectId: 'demo-drain',
    services: ['firestore'],
    clockStart: '2026-01-01T00:00:00Z',
    noConfigDiscovery: true,
  });
  t.after(() => world.dispose());
  return { world, tasks, getAdvanceCalls: () => advanceCalls };
}

test('clock.drain executes a 15-minute task in one step under default budget', async t => {
  const base = Date.parse('2026-01-01T00:00:00Z');
  const { world, tasks, getAdvanceCalls } = await startMockClockWorld(t, [base + 15 * 60_000]);
  const res = await world.clock.drain();
  assert.equal(tasks[0].fired, true);
  assert.equal(res.advancedMs, 15 * 60_000);
  assert.equal(getAdvanceCalls(), 1);
});

test('clock.drain handles exact max-budget boundary and leaves beyond-budget tasks queued', async t => {
  const base = Date.parse('2026-01-01T00:00:00Z');
  const exact = await startMockClockWorld(t, [base + 60_000]);
  const res = await exact.world.clock.drain({ max: 60_000 });
  assert.equal(exact.tasks[0].fired, true);
  assert.equal(res.advancedMs, 60_000);

  const over = await startMockClockWorld(t, [base + 61_000]);
  await assert.rejects(() => over.world.clock.drain({ max: 60_000 }), /exceeded max budget/);
  assert.equal(over.tasks[0].fired, false);
});

test('clock.drain uses nextEligibleMillis even when earliest task is beyond 32-row waiting sample', async t => {
  const base = Date.parse('2026-01-01T00:00:00Z');
  const dueList = Array.from({ length: 32 }, () => base + 45 * 60_000);
  dueList.push(base + 10 * 60_000);
  const { world, tasks } = await startMockClockWorld(t, dueList);
  const res = await world.clock.drain({ max: 'PT1H' });
  assert.ok(tasks.every(tk => tk.fired));
  assert.equal(res.advancedMs, 45 * 60_000);
});
