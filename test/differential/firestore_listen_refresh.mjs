// Read a live gRPC Listen response over a small window while a separate REST connection writes.
import assert from 'node:assert/strict';
import {once} from 'node:events';
import http2 from 'node:http2';

const [host, path, order, size, window, mode] = process.argv.slice(2);
const [count, bytes] = {pair: [2, 32], oldLimit: [64, 254 * 1024], overflow: [65, 254 * 1024],
  full: [1000, 40 * 1024]}[size];
const ids = Array.from({length: count}, (_, index) => index + 1);
if (order === 'descending') ids.reverse();

function integer(value) {
  const data = [];
  while (value >= 128) {
    data.push(128 | (value & 127));
    value >>>= 7;
  }
  return Buffer.from([...data, value]);
}

function field(tag, data) {
  const bytes = Buffer.from(data);
  return Buffer.concat([integer(tag * 8 + 2), integer(bytes.length), bytes]);
}

function add(id) {
  const target = Buffer.concat([field(3, field(2, path)), integer(40), integer(id)]);
  const msg = Buffer.concat([field(1, path.split('/documents/')[0]), field(2, target)]);
  const prefix = Buffer.alloc(5);
  prefix.writeUInt32BE(msg.length, 1);
  return Buffer.concat([prefix, msg]);
}

function fields(data) {
  let at = 0;
  function take() {
    let value = 0;
    for (let shift = 0; shift < 35; shift += 7) {
      assert(at < data.length);
      const byte = data[at++];
      value += (byte & 127) * 2 ** shift;
      if (byte < 128) return value;
    }
    assert.fail('invalid protobuf length');
  }
  const result = new Map();
  while (at < data.length) {
    const key = take();
    const tag = key >>> 3;
    assert(!result.has(tag), 'unexpected repeated field');
    if ((key & 7) === 0) result.set(tag, take());
    else {
      assert.equal(key & 7, 2);
      const length = take();
      assert(at + length <= data.length);
      result.set(tag, data.subarray(at, at + length));
      at += length;
    }
  }
  return result;
}

async function* frames(stream) {
  let data = Buffer.alloc(0);
  for await (const chunk of stream) {
    data = data.length ? Buffer.concat([data, chunk]) : chunk;
    while (data.length >= 5) {
      assert.equal(data[0], 0);
      const end = 5 + data.readUInt32BE(1);
      if (end > data.length) break;
      yield fields(data.subarray(5, end));
      data = data.subarray(end);
    }
  }
  assert.equal(data.length, 0);
}

async function write(value) {
  const response = await fetch('http://' + host + '/v1/' + path, {
    method: 'PATCH', headers: {'content-type': 'application/json', authorization: 'Bearer owner'},
    body: JSON.stringify({fields: {v: {stringValue: value}}}), signal: AbortSignal.timeout(10000)
  });
  assert.equal(response.status, 200);
  await response.arrayBuffer();
}

const clients = mode === 'slow' ? 3 : 1;
let waiting = 0;
let release;
let fail;
const written = new Promise((resolve, reject) => { release = resolve; fail = reject; });
const first = 'x'.repeat(bytes);

async function listen() {
  const session = http2.connect('http://' + host, {settings: {initialWindowSize: window === 'small' ? 8192 : 65535}});
  session.setTimeout(15000, () => session.destroy(new Error('Listen refresh stalled')));
  try {
    await once(session, 'localSettings');
    const request = session.request({':method': 'POST', ':path': '/google.firestore.v1.Firestore/Listen',
      'content-type': 'application/grpc', te: 'trailers', authorization: 'Bearer owner'});
    const status = [];
    request.on('trailers', headers => status.push(headers['grpc-status']));
    const replies = frames(request);
    function singleId(value) {
      if (typeof value === 'number') return value;
      assert(value && value.length >= 1 && value.length <= 2);
      const id = (value[0] & 127) + (value[1] || 0) * 128;
      assert.deepEqual(value, integer(id));
      return id;
    }
    async function receive() {
      const {done, value} = await replies.next();
      assert(!done, 'early end of Listen stream, status ' + status);
      return value;
    }
    async function boundary(kind, id) {
      const change = fields((await receive()).get(2));
      assert.equal(change.get(1) ?? 0, kind);
      if (id) assert.equal(singleId(change.get(2)), id);
      else assert(!change.has(2));
    }
    request.write(Buffer.concat(ids.map(add)));
    for (const id of ids) {
      await boundary(1, id);
      await boundary(3, id);
      await boundary(0);
    }
    if (++waiting === clients) write(first).then(release, fail);
    await written;
    const all = [];
    const barrier = mode === 'attach' || mode === 'finish';
    async function afterCommit() {
      await write('second');
      if (mode === 'attach') {
        await new Promise(resolve => request.write(add(count + 1), resolve));
      } else {
        await new Promise(resolve => request.end(resolve));
      }
      await new Promise((resolve, reject) => session.ping(error => error ? reject(error) : resolve()));
      if (mode === 'finish') await write('after-end');
    }
    for (const text of mode === 'slow' || barrier ? [first] : [first, 'second']) {
      if (text === 'second' && mode !== 'overlap' && mode !== 'burst') await write(text);
      const seen = [];
      for (let i = 0; i < count; i++) {
        const change = fields((await receive()).get(3));
        const doc = fields(change.get(1));
        assert.equal(doc.get(1).toString(), path);
        const entry = fields(doc.get(2));
        assert.equal(entry.get(1).toString(), 'v');
        assert(fields(entry.get(2)).get(17).equals(Buffer.from(text)));
        seen.push(singleId(change.get(5)));
        if (i === 0 && barrier) await afterCommit();
        if (i === 0 && text === first && mode === 'overlap') await write('second');
        if (i === 0 && text === first && mode === 'burst') {
          // This snapshot still has 999 large frames queued while the client holds its receive window.
          for (let n = 0; n < 5; n++) await write('intermediate-' + n);
          await write('second');
        }
        if (i === 0 && mode === 'cancel') {
          request.close(http2.constants.NGHTTP2_CANCEL);
          const probe = session.request({':method': 'POST', ':path': '/google.firestore.v1.Firestore/UnknownMethod',
            'content-type': 'application/grpc', te: 'trailers'});
          const statuses = [];
          for (const event of ['response', 'trailers']) probe.on(event, headers => {
            if (headers['grpc-status'] !== undefined) statuses.push(headers['grpc-status']);
          });
          probe.end(Buffer.alloc(5));
          for await (const chunk of probe) assert.equal(chunk.length, 0);
          assert.deepEqual(statuses, ['12']);
          return [];
        }
      }
      await boundary(0);
      all.push(seen);
    }
    if (barrier) {
      const changes = [];
      let added = false;
      let current = false;
      for (;;) {
        const next = await replies.next();
        if (next.done) {
          assert.fail('no complete snapshot before close');
        }
        const message = next.value;
        if (message.has(3)) {
          const change = fields(message.get(3));
          const doc = fields(change.get(1));
          assert.equal(doc.get(1).toString(), path);
          const entry = fields(doc.get(2));
          assert.equal(fields(entry.get(2)).get(17).toString(), 'second');
          const id = singleId(change.get(5));
          assert(id <= count || (added && !current && id === count + 1));
          changes.push(id);
          continue;
        }
        const event = fields(message.get(2));
        const kind = event.get(1) ?? 0;
        if (kind === 1 || kind === 3) {
          assert.equal(mode, 'attach');
          assert.equal(singleId(event.get(2)), count + 1);
          assert.equal(added, kind === 3);
          assert(!current);
          added = true;
          current = kind === 3;
          continue;
        }
        assert.equal(kind, 0);
        assert(!event.has(2));
        assert.equal(added, current);
        // A single global boundary must cover every target current at that point.
        const expected = Array.from({length: count + Number(added)}, (_, i) => i + 1);
        assert.deepEqual(changes, expected, 'inconsistent snapshot at global NO_CHANGE');
        if (mode === 'finish' || added) break;
      }
      all.push(changes);
    }
    if (mode !== 'finish') request.end();
    assert((await replies.next()).done);
    assert.deepEqual(status, ['0']);
    return all;
  } finally {
    session.destroy();
  }
}

console.log(JSON.stringify(await Promise.all(Array.from({length: clients}, listen))));
