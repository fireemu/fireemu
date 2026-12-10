// The reference's `tools/sdk-smoke-database/rest-replay.mjs` corpus (124 recorded production REST requests) against
// femu_cli. As the reference replayer does, it first installs the Rules the production instance had (its `RULES`,
// sent as `pythonJsonDumps` writes them, with the owner credential). The daemon runs strict with the default access
// open; a row whose answer depends on PATCH (RTDB-6) is counted as deferred instead of judged. Every other row is
// judged with the reference's own `judgeRow`.
//
//   node tools/conformance/rtdb-rest-replay.mjs --out <new dir> [--femu build/femu_cli] [--ref ~/work/firebase-emulator]
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const opt = (name, fallback) => {
  const at = process.argv.indexOf(name);
  return at >= 0 ? process.argv[at + 1] : fallback;
};
const out = opt('--out');
if (!out) throw Error('usage: --out <new dir> [--femu <femu_cli>] [--ref <reference checkout>]');
const femu = path.resolve(opt('--femu', 'build/femu_cli'));
const ref = path.resolve(opt('--ref', path.join(os.homedir(), 'work/firebase-emulator')));
const replayer = await import(pathToFileURL(path.join(ref, 'tools/sdk-smoke-database/rest-replay.mjs')));

const freePort = () => new Promise((resolve, reject) => {
  const server = createServer();
  server.once('error', reject);
  server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
});
const send = async (origin, { method, url, body, headers }) => {
  const response = await fetch(`${origin}${url}`, { method, body, headers, signal: AbortSignal.timeout(10000) });
  return { status: response.status, bodyText: await response.text(), etag: response.headers.get('etag') };
};
// Why a row cannot be judged before its unit lands.
const deferred = (request) => {
  if (request.method === 'PATCH' || request.id.startsWith('patch-')) return 'RTDB-6'; // a read of what a PATCH wrote too
  return null;
};

mkdirSync(out); // refuses an existing directory
const fixture = JSON.parse(readFileSync(path.join(ref, 'tools/sdk-smoke-database', replayer.FIXTURE), 'utf8'));
const [dbPort, httpPort] = [await freePort(), await freePort()];
const config = path.join(out, 'config.json');
writeFileSync(config, `${JSON.stringify({ schemaVersion: 1, profile: 'strict', database: { defaultAccess: 'open' }, daemon: { authProject: 'demo-rtdb-prodcompare' } })}\n`);
const ready = path.join(out, 'ready.json');
const child = spawn(femu, ['up', '--config', config, '--only', 'auth,database', '--database-port', String(dbPort), '--http-port', String(httpPort), '--firestore-port', '0', '--functions-port', '0', '--ready-file', ready, '--owner-stdin'], { stdio: ['pipe', 'ignore', 'inherit'] });
const exited = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
let summary;
try {
  for (let i = 0; !(existsSync(ready) && readFileSync(ready, 'utf8').length > 0); i++) {
    if (i > 150) throw Error('femu_cli did not become ready');
    await new Promise((r) => setTimeout(r, 200));
  }
  const origin = `http://127.0.0.1:${dbPort}`;
  const rules = await send(origin, { method: 'PUT', url: '/.settings/rules.json', body: replayer.pythonJsonDumps(replayer.RULES), headers: { authorization: 'Bearer owner' } });
  if (rules.status !== 200) throw Error(`installing the Rules answered ${rules.status}: ${rules.bodyText}`);
  const productionRows = fixture.rounds.flatMap((round) => round.rows);
  const rows = [];
  for (const [i, request] of replayer.localRequests(fixture).entries()) {
    const row = replayer.judgeRow(request.round, productionRows[i], await send(origin, request), request);
    const why = deferred(request);
    rows.push({ ...row, request: { method: request.method, url: request.url }, ...(why ? { deferred: why } : {}) });
  }
  const judged = rows.filter((r) => !r.deferred);
  summary = {
    rows: rows.length,
    judged: judged.length,
    matched: judged.filter((r) => r.verdict === 'MATCH').length,
    mismatched: judged.filter((r) => r.verdict === 'MISMATCH').map((r) => `${r.round}:${r.id}`),
    deferred: rows.filter((r) => r.deferred).reduce((acc, r) => ({ ...acc, [r.deferred]: (acc[r.deferred] ?? 0) + 1 }), {}),
    deferredMatched: rows.filter((r) => r.deferred && r.verdict === 'MATCH').length,
  };
  // The reference's `rest-server-values-replay.mjs` cases (10 recorded production observations), each through its
  // own `replayCase`; a case whose write is a PATCH waits for RTDB-6.
  const values = await import(pathToFileURL(path.join(ref, 'tools/sdk-smoke-database/rest-server-values-replay.mjs')));
  const valuesFixture = JSON.parse(readFileSync(path.join(ref, 'tools/sdk-smoke-database/fixtures/production-rest-server-values.json'), 'utf8'));
  const sendValue = async ({ method, path: at, body }) => {
    const response = await fetch(`${origin}${at}`, { method, body, headers: { authorization: 'Bearer owner', 'content-type': 'application/json' }, signal: AbortSignal.timeout(10000) });
    return { status: response.status, etag: response.headers.get('etag'), body: await response.text() };
  };
  const valueRows = [];
  for (const expected of valuesFixture.rows) {
    if (expected.request.method === 'PATCH') {
      valueRows.push({ id: expected.id, round: expected.round, deferred: 'RTDB-6' });
      continue;
    }
    const { result, actual } = await values.replayCase(expected, sendValue, 'svreplayfemu');
    valueRows.push({ id: expected.id, round: expected.round, verdict: result.verdict, result, actual });
  }
  summary.serverValues = {
    rows: valueRows.length,
    matched: valueRows.filter((r) => r.verdict === 'MATCH').length,
    deferred: valueRows.filter((r) => r.deferred).length,
  };
  for (const r of valueRows) if (!r.deferred && r.verdict !== 'MATCH') summary.mismatched.push(`server-values ${r.round}:${r.id}`);
  writeFileSync(path.join(out, 'comparison.json'), `${JSON.stringify({ summary, rows, valueRows }, null, 2)}\n`);
} finally {
  child.stdin.end(); // `--owner-stdin`: the daemon stops when its owner's pipe closes
  const timer = setTimeout(() => child.kill('SIGTERM'), 3000);
  await exited;
  clearTimeout(timer);
}
console.log(JSON.stringify(summary));
process.exit(summary.mismatched.length === 0 ? 0 : 1);
