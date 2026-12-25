// Measure time until Firestore is usable from the SDK, matching the reference implementation's tools/bench/bench.py (simplified macOS version).
// Start: right before spawning the engine process. End: when a preloaded firebase-admin Firestore (gRPC) client finishes
// set -> get (verify value) -> delete on one document. TCP accept latency is recorded separately for reference.
// Each trial uses a fresh process, work directory, ports, and SDK app, rotating engine order per block.
// Idle memory is the sum of RSS across the process group 1 second after readiness (reference uses Linux PSS, so values are not directly comparable).
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import assert from 'node:assert/strict';

const CONFORMANCE = path.join(os.homedir(), 'work/firebase-emulator/conformance');
const require = createRequire(path.join(CONFORMANCE, 'package.json'));
const admin = require('firebase-admin');
const { getFirestore } = require('firebase-admin/firestore');

const args = Object.fromEntries(process.argv.slice(2).map((a) => a.split('=')));
const TRIALS = Number(args.trials ?? 6);
const ENGINES = (args.engines ?? 'c,ref-emulator,ref-strict,official').split(',');
const OUT = args.out ?? path.join(path.dirname(new URL(import.meta.url).pathname), 'results.json');
const FEMU_CLI = args.femu ?? path.join(os.homedir(), 'work/fireemu-fstar/build/femu_cli');
const FIREEMU = args.fireemu;
const FIREBASE_CLI = path.join(CONFORMANCE, 'node_modules/firebase-tools/lib/bin/firebase.js');
const CACHE = path.join(os.homedir(), '.cache/firebase/emulators');

const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  s.on('error', reject);
});
const tcpOpen = (port) => new Promise((resolve) => {
  const s = net.connect(port, '127.0.0.1');
  s.once('connect', () => { s.destroy(); resolve(true); });
  s.once('error', () => resolve(false));
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const RULES = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{doc=**} {
      allow read: if request.auth != null && request.auth.uid == 'bench-user' && resource.data.owner == request.auth.uid;
      allow write: if false;
    }
  }
}
`;

async function command(engine, dir, project, ports) {
  const [fs_port, hub, ws, http, storage] = ports;
  fs.writeFileSync(path.join(dir, 'firestore.rules'), RULES);
  fs.writeFileSync(path.join(dir, 'firebase.json'), JSON.stringify({
    firestore: { rules: 'firestore.rules' },
    emulators: { firestore: { host: '127.0.0.1', port: fs_port, websocketPort: ws }, hub: { host: '127.0.0.1', port: hub },
                 ui: { enabled: false }, singleProjectMode: true },
  }));
  if (engine === 'c') {
    return [FEMU_CLI, ['up', '--only', 'firestore', '--project', project, '--firestore-port', String(fs_port),
      '--http-port', String(http), '--storage-port', String(storage), '--log-verbosity', 'quiet']];
  }
  if (engine.startsWith('ref-')) {
    fs.writeFileSync(path.join(dir, 'fireemu.json'), JSON.stringify({
      schemaVersion: 1, profile: engine === 'ref-strict' ? 'strict' : 'emulator', firebaseJson: 'firebase.json', bind: '127.0.0.1',
      projects: { requireDemoPrefix: true }, firestore: { edition: 'standard', apiMode: 'native' }, rules: { executionMode: 'native' },
    }));
    return [FIREEMU, ['up', '--config', path.join(dir, 'fireemu.json'), '--only', 'firestore', '--project', project,
      '--firestore-port', String(fs_port), '--hub-port', String(hub), '--http-port', String(http), '--storage-port', String(storage),
      '--ui-port', '0', '--logging-port', '0', '--log-verbosity', 'quiet']];
  }
  return [process.execPath, [FIREBASE_CLI, 'emulators:start', '--only', 'firestore', '--project', project,
    '--config', path.join(dir, 'firebase.json'), '--non-interactive', '--log-verbosity', 'QUIET']];
}

function groupRssKiB(pgid) {
  try {
    const pids = execFileSync('pgrep', ['-g', String(pgid)], { encoding: 'utf8' }).trim().split(/\s+/).filter(Boolean);
    if (!pids.length) return null;
    const out = execFileSync('ps', ['-o', 'rss=', '-p', pids.join(',')], { encoding: 'utf8' });
    return out.trim().split(/\s+/).reduce((a, b) => a + Number(b), 0);
  } catch { return null; }
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const done = new Promise((r) => child.once('exit', r));
  try { process.kill(-child.pid, 'SIGTERM'); } catch {}
  const t = await Promise.race([done.then(() => 'exit'), sleep(10000).then(() => 'timeout')]);
  if (t === 'timeout') { try { process.kill(-child.pid, 'SIGKILL'); } catch {} await done; }
  // A process group may outlive its leader (the official CLI's java child): wait for the group to empty.
  for (let i = 0; i < 200; i++) {
    try { execFileSync('pgrep', ['-g', String(child.pid)]); } catch { return; }
    await sleep(50);
  }
  try { process.kill(-child.pid, 'SIGKILL'); } catch {}
}

async function trial(engine, block) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bench-${engine}-`));
  const home = path.join(dir, 'home'); fs.mkdirSync(home);
  const ports = [await freePort(), await freePort(), await freePort(), await freePort(), await freePort()];
  const project = `demo-bench-${String(block).padStart(2, '0')}`;
  const [cmd, argv] = await command(engine, dir, project, ports);
  const env = { PATH: process.env.PATH, LANG: process.env.LANG ?? 'C', HOME: home, XDG_CONFIG_HOME: path.join(home, 'config'),
    CLOUDSDK_CONFIG: path.join(home, 'gcloud'), FIREBASE_EMULATORS_PATH: CACHE, CI: 'true', NO_COLOR: '1',
    FIREBASE_CLI_DISABLE_UPDATE_CHECK: '1', GCE_METADATA_HOST: '127.0.0.1:9' };
  if (process.env.JAVA_HOME) env.JAVA_HOME = process.env.JAVA_HOME;
  process.env.FIRESTORE_EMULATOR_HOST = `127.0.0.1:${ports[0]}`;
  const app = admin.initializeApp({ projectId: project }, `bench-${engine}-${block}`);
  const db = getFirestore(app);
  db.settings({ preferRest: false });
  const result = { engine, block, ok: false };
  const log = fs.openSync(path.join(dir, 'engine.log'), 'w');
  const t0 = performance.now();
  const child = spawn(cmd, argv, { cwd: dir, env, detached: true, stdio: ['ignore', log, log] });
  try {
    const deadline = t0 + 60000;
    while (!(await tcpOpen(ports[0]))) {
      if (child.exitCode !== null) throw new Error(`engine exited ${child.exitCode}`);
      if (performance.now() > deadline) throw new Error('TCP readiness deadline');
      await sleep(2);
    }
    result.tcp_ready_ms = performance.now() - t0;
    const nonce = `${engine}-${block}-${Math.random()}`;
    const d = db.doc('_bench_ready/probe');
    await d.set({ nonce });
    const got = await d.get(); assert.equal(got.get('nonce'), nonce);
    await d.delete();
    result.usable_ready_ms = performance.now() - t0;
    await sleep(1000);
    result.idle_rss_mib = (groupRssKiB(child.pid) ?? NaN) / 1024;
    result.ok = true;
  } catch (e) {
    result.error = String(e);
  } finally {
    await app.delete().catch(() => {});
    await stop(child);
    fs.closeSync(log);
    if (result.ok) fs.rmSync(dir, { recursive: true, force: true }); else result.dir = dir;
  }
  return result;
}

const results = [];
// One discarded warm-up per engine (file cache, JIT of the client), then TRIALS blocks with the order rotated.
for (const e of ENGINES) { const r = await trial(e, 0); r.discard = true; results.push(r); console.error(JSON.stringify(r)); }
for (let b = 1; b <= TRIALS; b++) {
  const order = ENGINES.map((_, i) => ENGINES[(i + b) % ENGINES.length]);
  for (const e of order) { const r = await trial(e, b); results.push(r); console.error(JSON.stringify(r)); }
}
fs.writeFileSync(OUT, JSON.stringify(results, null, 1));
const med = (xs) => { const s = [...xs].sort((a, b) => a - b); const n = s.length; return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : NaN; };
for (const e of ENGINES) {
  const rs = results.filter((r) => r.engine === e && !r.discard && r.ok);
  const fail = results.filter((r) => r.engine === e && !r.discard && !r.ok).length;
  console.log(`${e.padEnd(13)} n=${rs.length} fail=${fail} usable_ready_ms median=${med(rs.map((r) => r.usable_ready_ms)).toFixed(1)} ` +
    `min=${Math.min(...rs.map((r) => r.usable_ready_ms)).toFixed(1)} max=${Math.max(...rs.map((r) => r.usable_ready_ms)).toFixed(1)} ` +
    `tcp_median=${med(rs.map((r) => r.tcp_ready_ms)).toFixed(1)} idle_rss_mib_median=${med(rs.map((r) => r.idle_rss_mib)).toFixed(1)}`);
}
process.exit(0);
