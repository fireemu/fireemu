// Replay the public Rust conformance recipes against both local Firestore listeners.
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import http2 from 'node:http2';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {fileURLToPath, pathToFileURL} from 'node:url';

assert([5, 6].includes(process.argv.length), 'Usage: node firestore_grpc_request_size.mjs NATIVE RUST RUST_REPO [PYTHON_WITH_H2]');
const {runStreamRecipe} = await import(pathToFileURL(resolve(process.argv[4], 'conformance/src/firestore-probe/stream-session.mjs')));
const projectId = 'fireemu-oracle-sbx';
const table = await readFile(new URL('../../verification/pict/firestore-grpc-request-size.tsv', import.meta.url), 'utf8');
const rows = table.trim().split(/\r?\n/).slice(1).map(line => line.split('\t'));

function recipe(rpc, bytes) {
  if (bytes !== 'ordinary') {
    return {id: 'writes/limits/grpc-' + rpc + '-request-bytes/' + bytes, transport: 'grpc',
      action: rpc === 'unary' ? 'get-document-transaction-bytes' : 'write-stream-token-bytes', maxFrames: 1, wireBytes: Number(bytes)};
  }
  const actions = {'half-close': 'half-close-after-handshake', 'trailing-metadata': 'invalid-empty-write-after-handshake',
    'response-before-half-close': 'empty-write-response-before-half-close'};
  return {id: 'writes/write-stream-terminal/' + rpc, transport: 'grpc', action: actions[rpc], maxFrames: rpc === 'half-close' ? 1 : 2};
}

// Leave a refused first token open while a second connection completes a handshake.
async function openTokenAndSibling(endpoint) {
  const sessions = Array.from({length: 2}, () => http2.connect('http://' + endpoint));
  const db = Buffer.from('projects/' + projectId + '/databases/(default)');
  const database = Buffer.concat([Buffer.from([10, db.length]), db]);
  function frame(payload) {
    const header = Buffer.alloc(5);
    header.writeUInt32BE(payload.length, 1);
    return Buffer.concat([header, payload]);
  }
  function open(session) {
    return session.request({':method': 'POST', ':path': '/google.firestore.v1.Firestore/Write',
      'content-type': 'application/grpc', te: 'trailers', authorization: 'Bearer owner'});
  }
  try {
    for (const session of sessions) session.setTimeout(5000, () => session.destroy(new Error('Write timed out')));
    await Promise.all(sessions.map(session => once(session, 'localSettings')));
    const pending = open(sessions[0]);
    const events = [];
    const refusal = once(pending, 'trailers').then(([headers]) => {
      events.push('refusal');
      assert.equal(headers['grpc-status'], '10');
      assert.equal(decodeURIComponent(headers['grpc-message']), 'resuming a stream not supported');
    });
    pending.resume();
    await new Promise((ok, fail) => pending.write(frame(Buffer.concat([database, Buffer.from([34, 1, 1])])), err => err ? fail(err) : ok()));
    const sibling = open(sessions[1]);
    const handshake = once(sibling, 'data').then(([data]) => {
      assert(data.length > 5);
      events.push('sibling');
      sibling.end();
    });
    sibling.write(frame(database));
    await Promise.all([refusal, handshake]);
    assert.deepEqual(events, ['sibling', 'refusal']);
    pending.end();
    return events;
  } finally {
    for (const session of sessions) session.destroy();
  }
}

async function run(binary, reference, profile) {
  const directory = await mkdtemp(join(tmpdir(), 'firestore-grpc-request-size-'));
  const ready = join(directory, 'ready');
  const config = join(directory, 'config.json');
  await writeFile(config, JSON.stringify({schemaVersion: 1, profile}));
  const args = ['up', '--only', 'firestore', '--project', projectId, '--ready-file', ready,
    '--owner-stdin', '--http-port', '0', '--firestore-port', '0', '--ui-port', '0', '--storage-port', '0', '--config', config];
  if (reference) args.push('--auth-port', '0', '--hub-port', '0', '--logging-port', '0', '--eventarc-port', '0');
  const child = spawn(binary, args, {cwd: directory, stdio: ['pipe', 'ignore', 'inherit']});
  const exit = once(child, 'exit');
  try {
    let endpoint;
    for (let attempt = 0; attempt < 500 && !endpoint; attempt++) {
      assert.equal(child.exitCode, null);
      try {
        endpoint = JSON.parse(await readFile(ready)).environment.FIRESTORE_EMULATOR_HOST;
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
        await sleep(20);
      }
    }
    assert(endpoint);
    const [host, port] = endpoint.split(':');
    const results = {};
    for (const [rowProfile, rpc, bytes] of rows) {
      if (profile !== rowProfile) continue;
      const request = recipe(rpc, bytes);
      results[request.id] = await runStreamRecipe(request, {target: 'local', projectId, host, port: Number(port), token: 'owner'});
    }
    results.openTokenAndSibling = await openTokenAndSibling(endpoint);
    if (process.argv[5]) {
      const probe = fileURLToPath(new URL('firestore_write_terminal_frames.py', import.meta.url));
      Object.assign(results, JSON.parse(execFileSync(process.argv[5], [probe, endpoint, profile], {encoding: 'utf8'})));
    }
    return results;
  } finally {
    child.stdin.end();
    const fallback = setTimeout(() => child.kill('SIGTERM'), 5000);
    try { await exit; } finally { clearTimeout(fallback); await rm(directory, {recursive: true, force: true}); }
  }
}

for (const profile of ['strict', 'emulator']) {
  const reference = await run(resolve(process.argv[3]), true, profile);
  const actual = await run(resolve(process.argv[2]), false, profile);
  assert.deepEqual(actual, reference);
  console.log(profile, Object.keys(actual).length, 'public Firestore gRPC results match');
}
