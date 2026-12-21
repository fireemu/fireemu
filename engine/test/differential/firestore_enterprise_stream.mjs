// Compare large public ExecutePipeline streams under flow control on one multiplexed connection.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import http2 from 'node:http2';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';

const collection = 'projects/demo-pipeline/databases/(default)/documents/items';
const payloadBytes = 600 * 1024;
const names = Array.from({length: 30}, (_, i) => 'd' + String(i).padStart(2, '0'));
const table = await readFile(new URL('../../verification/pict/enterprise-stream.tsv', import.meta.url), 'utf8');
const rows = table.trim().split(/\r?\n/).slice(1).map(line => line.split('\t'));

// All submessage lengths in these two requests fit in one byte.
function field(number, bytes) {
  bytes = Buffer.from(bytes);
  assert(bytes.length < 128);
  return Buffer.concat([Buffer.from([number * 8 + 2, bytes.length]), bytes]);
}

function openQuery(session, empty) {
  const scan = Buffer.concat([field(1, 'collection'), field(2, field(5, '/items'))]);
  const stages = [field(1, scan)];
  if (empty) {
    stages.push(field(1, Buffer.concat([field(1, 'limit'), field(2, [16, 0])])));
  }
  const message = Buffer.concat([field(1, collection.split('/documents/')[0]), field(2, field(1, Buffer.concat(stages)))]);
  const header = Buffer.alloc(5);
  header.writeUInt32BE(message.length, 1);
  const request = session.request({
    ':method': 'POST', ':path': '/google.firestore.v1.Firestore/ExecutePipeline',
    'content-type': 'application/grpc', te: 'trailers', authorization: 'Bearer owner'
  });
  // Install listeners before sending: the paused stream's headers may arrive while its sibling is running.
  const statuses = [];
  request.on('response', headers => {
    if (headers['grpc-status'] !== undefined) statuses.push(headers['grpc-status']);
  });
  request.on('trailers', headers => statuses.push(headers['grpc-status']));
  request.end(Buffer.concat([header, message]));
  return {request, statuses};
}

async function drain(query, count) {
  const chunks = [];
  for await (const chunk of query.request) chunks.push(chunk);
  assert.deepEqual(query.statuses, ['0']);
  const wire = Buffer.concat(chunks);
  let offset = 0;
  const hashes = [];
  const documents = [];
  const updated = [];
  while (offset < wire.length) {
    assert(wire.length - offset >= 5);
    assert.equal(wire[offset], 0);
    const length = wire.readUInt32BE(offset + 1);
    offset += 5;
    assert(length <= wire.length - offset);
    const msg = wire.subarray(offset, offset + length);
    hashes.push(createHash('sha256').update(msg).digest('hex'));
    if (count) {
      assert(length > payloadBytes);
      const found = names.filter(name => msg.includes(Buffer.from(collection + '/' + name)));
      assert.equal(found.length, 1);
      documents.push(found[0]);
      if (msg.includes(Buffer.from('yyyyyyyyyyyyyyyy'))) updated.push(found[0]);
    }
    offset += length;
  }
  assert.equal(hashes.length, count || 1);
  if (count) assert.deepEqual([...documents].sort(), names);
  return {documents, hashes, updated};
}

async function writeDocument(host, name, value) {
  const response = await fetch('http://' + host + '/v1/' + collection + '/' + name, {
    method: 'PATCH', headers: {'content-type': 'application/json', authorization: 'Bearer owner'},
    body: JSON.stringify({fields: {v: {stringValue: value.repeat(payloadBytes)}}}), signal: AbortSignal.timeout(10000)
  });
  assert.equal(response.status, 200);
  await response.arrayBuffer();
}

async function scenario(host, initial, finish) {
  const window = {Zero: 0, Small: 4096, Default: 65535}[initial];
  const session = http2.connect('http://' + host, {settings: {initialWindowSize: window}});
  session.setTimeout(15000, () => session.destroy(new Error('HTTP/2 scenario timed out')));
  try {
    await once(session, 'localSettings');
    const primary = openQuery(session, false);
    if (window === 0) {
      await once(primary.request, 'response');
      // An unavailable method needs only trailers and can finish while every stream has zero DATA credit.
      const probe = session.request({':method': 'POST', ':path': '/google.firestore.v1.Firestore/UnknownMethod',
        'content-type': 'application/grpc', te: 'trailers', authorization: 'Bearer owner'});
      const status = [];
      for (const event of ['response', 'trailers']) probe.on(event, headers => {
        if (headers['grpc-status'] !== undefined) status.push(headers['grpc-status']);
      });
      probe.end(Buffer.alloc(5));
      for await (const chunk of probe) assert.equal(chunk.length, 0);
      assert.deepEqual(status, ['12']);
      assert.equal(primary.request.readableLength, 0);
      await new Promise((ok, fail) => session.settings({initialWindowSize: 4096}, err => err ? fail(err) : ok()));
    }
    await once(primary.request, 'readable');
    const prefix = primary.request.read(1);
    assert.deepEqual(prefix, Buffer.from([0]));
    primary.request.unshift(prefix);
    // The consumer has not drained a complete document. Its sibling must finish on the same session.
    const sibling = await drain(openQuery(session, true), 0);
    if (finish === 'Cancel') {
      const closed = once(primary.request, 'close');
      primary.request.close(http2.constants.NGHTTP2_CANCEL);
      await closed;
      assert.equal(primary.request.rstCode, http2.constants.NGHTTP2_CANCEL);
      return {sibling, afterCancel: await drain(openQuery(session, true), 0)};
    }
    // Retain the original stream across a live write. A new query reads the new value.
    if (window === 0) await writeDocument(host, 'd27', 'y');
    await new Promise((ok, fail) => session.settings({initialWindowSize: 1024 * 1024}, err => err ? fail(err) : ok()));
    const captured = await drain(primary, names.length);
    if (window === 0) {
      const fresh = await drain(openQuery(session, false), names.length);
      assert.deepEqual(fresh.documents, captured.documents);
      assert.equal(fresh.documents.at(-1), 'd27');
      assert.deepEqual(captured.updated, []);
      assert.deepEqual(fresh.updated, ['d27']);
      await writeDocument(host, 'd27', 'x');
    }
    return {sibling, primary: captured};
  } finally {
    session.destroy();
  }
}

async function run(binary, reference, profile) {
  const directory = await mkdtemp(join(tmpdir(), 'femu-enterprise-stream-'));
  const ready = join(directory, 'ready');
  const config = join(directory, 'config.json');
  await writeFile(config, JSON.stringify({schemaVersion: 1, profile: profile.toLowerCase(),
    daemon: {clockStart: '2026-08-29T12:01:00Z'}, firestore: {edition: 'enterprise', apiMode: 'native'}}));
  const args = ['up', '--only', 'firestore', '--project', 'demo-pipeline', '--ready-file', ready,
    '--owner-stdin', '--http-port', '0', '--firestore-port', '0', '--config', config];
  if (reference) args.push('--ui-port', '0', '--hub-port', '0', '--logging-port', '0');
  const child = spawn(binary, args, {stdio: ['pipe', 'ignore', 'inherit']});
  const exit = once(child, 'exit');
  try {
    let host;
    for (let attempt = 0; attempt < 500 && !host; attempt++) {
      assert.equal(child.exitCode, null);
      try {
        host = JSON.parse(await readFile(ready)).environment.FIRESTORE_EMULATOR_HOST;
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
        await sleep(20);
      }
    }
    assert(host);
    for (const name of names) await writeDocument(host, name, 'x');
    const results = [];
    for (const [p, window, finish] of rows) {
      if (p === profile) results.push(await scenario(host, window, finish));
    }
    return results;
  } finally {
    child.stdin.end();
    const fallback = setTimeout(() => child.kill('SIGTERM'), 5000);
    try { await exit; } finally { clearTimeout(fallback); await rm(directory, {recursive: true, force: true}); }
  }
}

assert.equal(process.argv.length, 4, 'Usage: node firestore_enterprise_stream.mjs NATIVE RUST');
for (const profile of ['Emulator', 'Strict']) {
  const expected = await run(resolve(process.argv[3]), true, profile);
  const actual = await run(resolve(process.argv[2]), false, profile);
  assert.deepEqual(actual, expected);
  console.log(profile, '30-document stream, small windows and cancellation match');
}
