import assert from 'node:assert/strict';
import http from 'node:http';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createTestWorld } from '../fireemu/testing.mjs';

async function startMockClockWorld(t, initialTasksMs, failure, services = ['firestore'], firebase) {
  const tasks = initialTasksMs.map((dueAtMs, i) => ({ id: i, dueAtMs, fired: false }));
  let nowMs = Date.parse('2026-01-01T00:00:00Z');
  let advanceCalls = 0, statusCalls = 0;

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
      if (Array.isArray(failure)) {
        if (req.url.endsWith(':awaitIdle')) {
          const status = failure.shift();
          if (typeof status === 'function') return status(value => send(200, {idle:true, status:value}));
          return send(200, {idle:true, status});
        }
        if (req.url.endsWith('/invocations')) {
          const result = failure.length ? {outcome:'http 500'} : {status:429};
          return send(200, {invocations:[{function:'dispatch', ...result}, {status:200}]});
        }
      }
      if (req.url === '/v1/sessions/default/functions/invocations' && failure === 'restoreTask') {
        return send(200, {invocations:[{functionName:'dispatch', error:{message:'task error'}}]});
      }
      if (req.url === '/v1/sessions/default/functions/history') return send(200, {history:[
        { function:'seed', outcome:'failed: boom' }, { function:'later', outcome:'success' },
      ]});
      if (req.url === '/v1/sessions/default/functions') {
        if (!services.some(service => service.split(':')[0] === 'functions')) {
          return send(404, { error: { message: 'NOT_FOUND : no functions runtime is configured' } });
        }
        statusCalls++;
        if (failure?.startsWith('restore')) return send(200, { deadLettered: 0, tasks: { failedTotal: 0 } });
        const finished = tasks.some(task => task.fired);
        return send(200, {
          deadLettered: 3 + Number(finished && failure === 'event'),
          tasks: { failedTotal: 5 + Number(finished && failure === 'task') },
        });
      }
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
        if (failure === 'noRuntime') return send(200, {idle:true, note:'no functions runtime is configured'});
        if (failure === 'nullStatus') return send(200, {idle:true, status:null, deadLettered:7});
        const pending = tasks.filter(tk => !tk.fired);
        if (failure?.startsWith('restore')) return send(200, { idle: true, deadLettered:99, status: {
          deadLettered: Number(failure === 'restoreEvent'), tasks: { failedTotal: Number(failure === 'restoreTask') },
        } });
        if (pending.length === 0) return send(200, failure === "idle" ? { idle: true, deadLettered: 4 } : { idle: true });
        if (body.scope === 'runnable') {
          const runnable = pending.filter(tk => tk.dueAtMs <= nowMs);
          for (const task of runnable) task.fired = true;
          return send(200, { idle: true });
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
                runnable: pending.filter(task => task.dueAtMs <= nowMs).length,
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
  t.after(() => { server.closeAllConnections?.(); server.close(); });

  const dir = await mkdtemp(join(tmpdir(), 'fireemu-drain-mock-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const bin = join(dir, 'mock-fireemu');
  const script = `#!/bin/sh
${failure === 'warn' ? "printf 'prefix warning: ignore\\nwarning: first\\nnote: second\\n' >&2" : ""}
printf '%s\\n' "$@" > "$0.args"
ready=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--ready-file" ]; then ready="$2"; shift 2; continue; fi
  shift
done
printf '{"schemaVersion":1,"pid":%s,"projectId":"demo-drain","controlUrl":"http://127.0.0.1:%s","controlToken":"tok","environment":${failure === 'missingHost' ? '{}' : '{"FIREEMU_FUNCTIONS_HOST":"127.0.0.1:5001"}'}}' "$$" "${port}" > "$ready"
cat >/dev/null
`;
  await writeFile(bin, script, 'utf8');
  await chmod(bin, 0o755);

  if(firebase) await writeFile(join(dir,'firebase.json'),firebase);
  const world = await createTestWorld({
    ...(firebase ? {cwd:dir,firebaseJson:'firebase.json'} : {}),
    binaryPath: bin,
    projectId: 'demo-drain',
    services: services ?? undefined,
    clockStart: '2026-01-01T00:00:00Z',
    noConfigDiscovery: true,
  });
  t.after(() => world.dispose());
  return { world, args: (await readFile(bin+".args","utf8")).split("\n"), tasks, getStatusCalls: () => statusCalls, getAdvanceCalls: () => advanceCalls };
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

async function startMockEnvWorld(t, basePort) {
  const server = http.createServer((req, res) => {
    const buf = Buffer.from(JSON.stringify({ ok: true, ready: true }));
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': buf.length });
    res.end(buf);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  t.after(() => { server.closeAllConnections?.(); server.close(); });

  const dir = await mkdtemp(join(tmpdir(), 'fireemu-env-stack-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const bin = join(dir, 'mock-fireemu');
  const countFile = join(dir, 'count');
  const script = `#!/bin/sh
ready=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--ready-file" ]; then ready="$2"; shift 2; continue; fi
  shift
done
c=0
if [ -f "${countFile}" ]; then c=$(cat "${countFile}"); fi
c=$((c + 1))
echo "$c" > "${countFile}"
p=$((${basePort} + c))
printf '{"schemaVersion":1,"pid":%s,"projectId":"demo-env","controlUrl":"http://127.0.0.1:%s","controlToken":"tok","environment":{"FIRESTORE_EMULATOR_HOST":"127.0.0.1:%s"}}' "$$" "${port}" "$p" > "$ready"
cat >/dev/null
`;
  await writeFile(bin, script, 'utf8');
  await chmod(bin, 0o755);

  const world = await createTestWorld({
    binaryPath: bin,
    projectId: 'demo-env',
    services: ['firestore'],
    clockStart: '2026-01-01T00:00:00Z',
    noConfigDiscovery: true,
  });
  t.after(() => world.dispose());
  return world;
}

test('overlapping injectEnv across two worlds restores cleanly in either release order and protects top world on lower restart', async t => {
  const worldA = await startMockEnvWorld(t, 18100);
  const worldB = await startMockEnvWorld(t, 18200);
  const target = { FIRESTORE_EMULATOR_HOST: 'sentinel-original', UNRELATED: 'keep' };

  const restoreA = worldA.injectEnv(target);
  assert.equal(target.FIRESTORE_EMULATOR_HOST, '127.0.0.1:18101');
  const restoreB = worldB.injectEnv(target);
  assert.equal(target.FIRESTORE_EMULATOR_HOST, '127.0.0.1:18201');

  // Restarting lower world A while B is on top must NOT overwrite B's endpoints
  await worldA.reset({ mode: 'restart' });
  assert.equal(target.FIRESTORE_EMULATOR_HOST, '127.0.0.1:18201');

  // Out-of-order release: releasing A first keeps B active
  restoreA();
  assert.equal(target.FIRESTORE_EMULATOR_HOST, '127.0.0.1:18201');

  // Releasing B restores the original sentinel, NOT retired A
  restoreB();
  assert.equal(target.FIRESTORE_EMULATOR_HOST, 'sentinel-original');
  assert.equal(target.UNRELATED, 'keep');

  // LIFO release order also restores A's restarted endpoint, then original
  const restoreA2 = worldA.injectEnv(target);
  assert.equal(target.FIRESTORE_EMULATOR_HOST, '127.0.0.1:18102');
  const restoreB2 = worldB.injectEnv(target);
  assert.equal(target.FIRESTORE_EMULATOR_HOST, '127.0.0.1:18201');
  restoreB2();
  assert.equal(target.FIRESTORE_EMULATOR_HOST, '127.0.0.1:18102');
  restoreA2();
  assert.equal(target.FIRESTORE_EMULATOR_HOST, 'sentinel-original');
});

test('clock.drain detects only new failures while runnable work settles without a clock move', async t => {
  const base = Date.parse('2026-01-01T00:00:00Z');
  for (const failure of ['task', 'event']) {
    const { world, getAdvanceCalls } = await startMockClockWorld(t, [base], failure, [failure === 'task' ? 'functions' : 'functions:worker']);
    await assert.rejects(world.clock.drain({ failOnFunctionError: true }),
      failure === 'task' ? /1 failed task/ : /1 dead-lettered event/);
    assert.equal(getAdvanceCalls(), 0);
    await world.clock.drain({ failOnFunctionError: true });
  }
  const { world } = await startMockClockWorld(t, [base], 'task', ['functions']);
  await world.clock.drain();
});

test('clock.drain needs no Functions status when only Firestore is selected', async t => {
  const { world } = await startMockClockWorld(t, []);
  const result = await world.clock.drain({ failOnFunctionError: true });
  assert.equal(result.advancedMs, 0);
  assert.equal(result.idle.idle, true);
});

test('wireBrowser installs only the public browser payload before navigation', async t => {
  const { world } = await startMockClockWorld(t, []);
  const target = { async addInitScript(fn, arg) {
    const window = {};
    Function('window', 'arg', `(${fn})(arg)`)(window, structuredClone(arg));
    this.window = window;
  } };
  for (const globalName of [undefined, 'myWorld']) {
    await world.wireBrowser(target, { globalName });
    assert.deepEqual(target.window, { [globalName ?? '__FIREEMU__']: {
      endpoints: world.endpoints, sdkConfig: world.sdkConfig, projectId: 'demo-drain', profile: 'strict',
    } });
  }
  await assert.rejects(world.wireBrowser({}), /addInitScript/);
  for (const globalName of ['', '  ', 42, '__proto__', 'constructor', 'prototype']) {
    await assert.rejects(world.wireBrowser(target, { globalName }), /globalName/);
  }
});

test('awaitIdle checks only new failures when requested', async t => {
  for (const failure of ['restoreEvent', 'restoreTask']) {
    const { world, getStatusCalls } = await startMockClockWorld(t, [], failure, ['functions']);
    await assert.rejects(world.awaitIdle({ failOnError: true }), failure === 'restoreTask' ? /1 failed task.*dispatch.*task error/ : /1 dead-lettered/);
    assert.equal(getStatusCalls(), 0);
    await world.resetState();
    const results = await Promise.allSettled([world.awaitIdle({failOnError:true}), world.awaitIdle({failOnError:true})]);
    assert.equal(results.filter(result => result.status === 'rejected').length, 1);
    await world.resetState();
    await world.awaitIdle();
    assert.ok((await world.awaitIdle({failOnError:true})).idle);
  }
  for (const failure of ['event', 'task', 'idle']) {
    const { world } = await startMockClockWorld(t, failure === 'idle' ? [] : [0], failure, ['functions']);
    await assert.rejects(world.awaitIdle({ failOnError: 1 }), /boolean/);
    await assert.rejects(world.awaitIdle({ scope: 'runnable', failOnError: true }),
      failure === 'task' ? /6 failed task/ : /awaitIdle: 4 dead-lettered/);
    assert.ok((await world.awaitIdle()).idle);
    assert.ok((await world.awaitIdle({ failOnError: false })).idle);
    if (failure !== 'idle') assert.ok((await world.awaitIdle({ failOnError: true })).idle);
  }
  const { world } = await startMockClockWorld(t, []);
  assert.ok((await world.awaitIdle({ failOnError: true })).idle);
});

test('completed failures are reported once per world and again after restore or reset', async t => {
  const { world } = await startMockClockWorld(t, [], 'event', ['functions']);
  await world.checkpoint('saved');
  for (const reset of [async () => {}, () => world.restore('saved'), () => world.resetState(), () => world.reset()]) {
    await reset();
    await assert.rejects(world.awaitIdle({failOnError:true}), /3 dead-lettered.*5 failed task.*seed.*boom/);
    assert.ok((await world.awaitIdle({failOnError:true})).idle);
  }
});

test('daemon diagnostics forward only warnings and notes', async t => {
  const lines = [];
  const stub = t.mock.method(process.stderr, 'write', line => { lines.push(line); return true; });
  await startMockClockWorld(t, [], 'warn');
  stub.mock.restore();
  assert.deepEqual(lines, ['warning: first\n', 'note: second\n']);
});

test('legacy idle responses without status skip default probes and report the larger dead-letter count', async t => {
  for (const failure of ['nullStatus', 'idle']) {
    const { world, getStatusCalls } = await startMockClockWorld(t, [], failure, ['functions']);
    await world.awaitIdle();
    assert.equal(getStatusCalls(), 0);
    await assert.rejects(world.awaitIdle({failOnError:true}), failure === 'idle' ? /4 dead-lettered/ : /7 dead-lettered/);
    assert.equal(getStatusCalls(), 1);
  }
});

test('awaitIdle retains session dead letters and ignores late responses', async t => {
  let started;
  const pending = new Promise(resolve => { started = resolve; });
  const status = (epoch, deadLettered, failedTotal) => ({epoch, deadLettered, tasks:{failedTotal}});
  const statuses = [status(1,2,3), status(2,2,0), status(2,3,0), started, status(2,3,2),
    status(1,9,9), status(2,3,2), status(3,1,0), status(3,1,1)];
  const {world} = await startMockClockWorld(t, [], statuses, ['functions']);
  await world.awaitIdle();
  const check = () => world.awaitIdle({failOnError:true});
  await check();
  await assert.rejects(check(), /1 dead-lettered event\(s\) \(dispatch.*http 500/);
  const late = check();
  const release = await pending;
  try {
    await assert.rejects(check(), /2 failed task/);
  } finally {
    release(status(2,2,1));
  }
  await late;
  await check();
  await check();
  await assert.rejects(check(), /1 dead-lettered/);
  await assert.rejects(check(), /awaitIdle: 1 failed task.*dispatch.*429/);
});

test('awaitIdle reports a paused runner on every checked call', async t => {
  const waiting = {runnerAlive:false, restartPaused:false};
  const recovered = {...waiting, deadLettered:1};
  const paused = {...recovered, restartPaused:true};
  const {world} = await startMockClockWorld(t, [], [waiting, {...waiting, restartPaused:true}, paused, paused, recovered], ['functions']);
  assert.ok((await world.awaitIdle({failOnError:true})).idle);
  assert.ok((await world.awaitIdle()).idle);
  for (let i = 0; i < 2; i++) await assert.rejects(world.awaitIdle({failOnError:true}), /runner.*unavailable/);
  await assert.rejects(world.awaitIdle({failOnError:true}), /1 dead-lettered/);
});

test('explicit firebaseJson augments only implicit services', async t => {
  const config = '{"hosting":{"public":"public"},"emulators":{"database":{},"pubsub":{},"hosting":{},"ui":{}}}';
  for(const [services,input,expected] of [
    [null,'{"emulators":{"functions":{"port":5001}}}','auth,firestore,storage'],
    [null,config,'auth,firestore,storage,pubsub,database,hosting'],
    [['auth'],config,'auth'],
    [null,'{"hosting":{"source":"."},"emulators":{"hosting":{"port":5000}}}','auth,firestore,storage'],
    [null,'{"hosting":{},"emulators":{"hosting":{"port":5000}}}','auth,firestore,storage'],
    [null,'{"hosting":[{"public":"a"},{"source":"."}],"emulators":{"hosting":{"port":5000}}}','auth,firestore,storage'],
    [null,'{"emulators":{"hosting":{"port":5000},"database":null}}','auth,firestore,storage'],
    [null,'{"emulators":{"hosting":{"port":5000},"database":false}}','auth,firestore,storage'],
    [null,'{"emulators":{"hosting":{"port":5000},"database":[]}}','auth,firestore,storage'],
  ]){
    const {args}=await startMockClockWorld(t,[],undefined,services,input);
    assert.equal(args[args.indexOf('--only')+1],expected);
  }
});

test('malformed firebaseJson rejects implicit and explicit services', async t => {
  for (const services of [null, ['auth']]) {
    await assert.rejects(startMockClockWorld(t, [], undefined, services, '{'), SyntaxError);
  }
});

test('awaitIdle distinguishes a cold function from an isolated worker paused after six crashes', {
  skip: !process.env.FIREEMU_TEST_BINARY, timeout: 30000,
}, async t => {
  const cwd = await mkdtemp(join(tmpdir(), 'fireemu-isolated-idle-'));
  t.after(() => rm(cwd, {recursive:true, force:true}));
  await mkdir(join(cwd, 'functions'));
  await writeFile(join(cwd, 'functions/package.json'), '{"main":"index.js"}');
  await writeFile(join(cwd, 'functions/index.js'), `
    exports.crash = Object.assign(() => process.exit(1), {
      __endpoint: {platform:'gcfv2', httpsTrigger:{}},
    });
  `);
  const world = await createTestWorld({
    cwd, binaryPath: process.env.FIREEMU_TEST_BINARY, services: ['functions'],
    config: {schemaVersion:1, functions:{source:'functions', isolation:'function'}},
  });
  t.after(() => world.dispose());
  const checked = () => world.awaitIdle({failOnError:true});
  assert.equal((await checked()).idle, true);
  const url = `http://${world.environment.FIREEMU_FUNCTIONS_HOST}/${world.projectId}/us-central1/crash`;
  for (let i = 0; i < 6; i++) {
    const response = await fetch(url);
    assert.equal(response.status, 502, await response.text());
  }
  await assert.rejects(checked(), /restartPaused: true/);
  assert.equal((await world.awaitIdle()).idle, true);
  await assert.rejects(checked(), /restartPaused: true/);
});

test('awaitIdle skips status without a Functions endpoint or runtime', async t => {
  for (const failure of ['missingHost', 'noRuntime']) {
    const {world, getStatusCalls} = await startMockClockWorld(t, [], failure, ['functions']);
    assert.ok((await world.awaitIdle({failOnError:true})).idle);
    assert.equal(getStatusCalls(), 0);
  }
});
