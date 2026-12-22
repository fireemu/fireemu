// Keep a single bidirectional Listen request open while the Python driver commits changes.
import assert from 'node:assert/strict';
import http2 from 'node:http2';
import {createInterface} from 'node:readline';

const client = http2.connect('http://' + process.argv[2]);
client.setTimeout(5000, () => client.destroy(new Error('Listen stalled')));
const input = createInterface({input: process.stdin});
try {
  const stream = client.request({':method': 'POST', ':path': '/google.firestore.v1.Firestore/' + (process.argv[3] || 'Listen'),
    'content-type': 'application/grpc', te: 'trailers', authorization: 'Bearer owner'});
  input.on('line', line => {
    const message = Buffer.from(line, 'base64');
    const prefix = Buffer.alloc(5);
    prefix.writeUInt32BE(message.length, 1);
    stream.write(Buffer.concat([prefix, message]));
  });
  input.on('close', () => stream.end());
  let status;
  stream.on('trailers', headers => { status = headers['grpc-status']; });
  let bytes = Buffer.alloc(0);
  for await (const chunk of stream) {
    bytes = Buffer.concat([bytes, chunk]);
    while (bytes.length >= 5) {
      assert.equal(bytes[0], 0);
      const end = 5 + bytes.readUInt32BE(1);
      if (bytes.length < end) break;
      console.log(bytes.subarray(5, end).toString('base64'));
      bytes = bytes.subarray(end);
    }
  }
  assert.equal(bytes.length, 0);
  assert.equal(status, '0');
} finally {
  input.close();
  client.destroy();
}
