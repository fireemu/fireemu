// The priority suite (owner 2757): its table (POST below `.priority`, pushes at the path-length limit, repeated and mixed members,
// `.priority` reads under six Rules documents), the Rules documents, the limit parents for any scope, and the suite inside the
// observer run: seed, prefix cleanup, baseline restore, counts, approval basis 2757, the read-back.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { DOCUMENTS, LIMIT_POSTS, MEMBER_PUTS, PATH_BYTES, PRIORITY_AREA, PRIORITY_CASES, PRIORITY_POSTS, PRIORITY_PROFILES, PUSH_ID_BYTES, READS, SEED, limitParent, priorityRules, priorityTable } from './priority-suite.mjs';
import { MAX_PROBES, runRulesSyntaxProfile } from './rules-syntax-suite.mjs';
import { checkApproval, scriptManifest } from './lib.mjs';
import { SUITES, backstopMs, expectedObservations, run } from './observer.mjs';
import { READBACK_SUITES, readback } from './readback.mjs';

const BASELINE = readFileSync(new URL('../rest-observer/baseline.rules.jsonc', import.meta.url), 'utf8');
const PREFIX = '/sdkpriority', SCOPE = `sdkpriority/${PRIORITY_AREA}/r1-priority`;
const TABLE = priorityTable(SCOPE);
const answer = (status, text = '') => ({ status, text, bodyBytes: Buffer.byteLength(text), utf8: true, clipped: false, headers: {} });
const url = (rel, query) => `http://h/${rel}${query ? `?${query}` : ''}`;

test('the table: a seed, the admin rows, then each document as a load row and its three anonymous reads; ids unique', () => {
  assert.equal(TABLE[0].id, 'seed'); assert.deepEqual(JSON.parse(TABLE[0].body), SEED);
  assert.equal(new Set(PRIORITY_CASES).size, PRIORITY_CASES.length);
  assert.deepEqual(PRIORITY_CASES, TABLE.map(x => x.id));
  assert.equal(TABLE.length, 1 + (PRIORITY_POSTS.length + 1) + (LIMIT_POSTS.length + 1) + 2 * MEMBER_PUTS.length + DOCUMENTS.length * (1 + READS.length));
  assert.equal(TABLE.length, 67);
  const firstLoad = TABLE.findIndex(x => x.id.startsWith('load-'));
  assert.ok(TABLE.slice(0, firstLoad).every(x => x.doc === null && x.identity === 'admin'), 'the admin rows run under the baseline Rules');
  for (const d of DOCUMENTS) {
    const at = TABLE.findIndex(x => x.id === `load-${d.id}`);
    assert.deepEqual(TABLE[at], { id: `load-${d.id}`, doc: d.id, identity: 'admin', method: 'PUT', path: '/.settings/rules.json', query: '' });
    assert.deepEqual(TABLE.slice(at + 1, at + 4), READS.map(([id, p]) => ({ id: `pr-${d.id}-${id}`, doc: d.id, identity: 'anonymous', method: 'GET', path: p, query: '' })));
  }
  assert.deepEqual(READS.map(r => r[1]), ['/users/u1/.priority.json', '/users/u1/a/.priority.json', '/users/u2/.priority.json']);
});

test('the admin rows are exactly these requests', () => {
  const row = id => { const { method, path: p, query, body } = TABLE.find(x => x.id === id); return [method, p, query, body]; };
  assert.deepEqual(row('pp-object'), ['POST', '/pp/.priority.json', '', '{"a":1}']);
  assert.deepEqual(row('pp-null'), ['POST', '/pp/.priority.json', '', 'null']);
  assert.deepEqual(row('pp-invalid'), ['POST', '/pp/.priority.json', '', '{']);
  assert.deepEqual(row('pp-read'), ['GET', '/pp.json', 'format=export', undefined]);
  assert.deepEqual(row('lg-read'), ['GET', '/lg.json', 'shallow=true', undefined]);
  assert.deepEqual(row('mo-dup-leaf'), ['PUT', '/mo/dup-leaf.json', '', '{"a":1,"a":2}']);
  assert.deepEqual(row('mo-dup-leaf-read'), ['GET', '/mo/dup-leaf.json', 'format=export', undefined]);
  assert.deepEqual(row('mo-null-then-value'), ['PUT', '/mo/null-then-value.json', '', '{"x":null,".value":1}']);
  assert.deepEqual(row('mo-child-then-sv'), ['PUT', '/mo/child-then-sv.json', '', '{"x":1,".sv":"timestamp"}']);
  assert.deepEqual(row('mo-sv-bogus-value'), ['PUT', '/mo/sv-bogus-value.json', '', '{".sv":"bogus",".value":7}']);
  assert.deepEqual(LIMIT_POSTS.map(([total, id]) => `${total}-${id}`), ['766-member', '766-null-member', '766-replaced', '768-number', '768-null', '768-empty', '768-null-member', '768-member', '769-number', '769-null', '769-empty', '769-null-member', '769-member']);
  assert.equal(row('lg-766-replaced')[3], '{"a":{"b":2},"a":0}');
  // every member-order write has its own read, right after it
  for (const [id] of MEMBER_PUTS) { const at = TABLE.findIndex(x => x.id === `mo-${id}`); assert.equal(TABLE[at + 1].id, `mo-${id}-read`); assert.equal(TABLE[at + 1].path, TABLE[at].path); }
});

test('the limit parents: the pushed child of each row has exactly the path bytes the row names, for this scope and for random ones', () => {
  const childBytes = (scope, parent) => Buffer.byteLength(`${scope}/lg/${parent}/`) + PUSH_ID_BYTES;
  for (const [total, id] of LIMIT_POSTS) {
    const p = TABLE.find(x => x.id === `lg-${total}-${id}`).path;
    assert.match(p, /^\/lg\/k+\.json$/);
    assert.equal(childBytes(SCOPE, p.slice(4, -5)), total, id);
  }
  assert.equal(PATH_BYTES, 768);
  // a single parent key of 747 bytes at the root is exactly at the limit: the shape the official emulator was measured with
  assert.equal(Buffer.byteLength(`${'a'.repeat(747)}/`) + PUSH_ID_BYTES, PATH_BYTES);
  let seed = 7; const next = n => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  for (let i = 0; i < 300; i++) {
    const prefix = Array.from({ length: 1 + next(3) }, () => 'p'.repeat(1 + next(12))).join('/'), scope = `${prefix}/${PRIORITY_AREA}/${PRIORITY_PROFILES[next(2)]}`;
    for (const total of [PATH_BYTES - 2, PATH_BYTES, PATH_BYTES + 1]) assert.equal(childBytes(scope, limitParent(scope, total)), total);
  }
  assert.throws(() => limitParent('x'.repeat(760), PATH_BYTES), /no room/);
  assert.throws(() => limitParent(SCOPE, 10), /no room/);
});

test('each document grants nothing outside the prefix, holds its own ready path only, and the same scope Rules in both profiles', () => {
  for (const d of DOCUMENTS) {
    const { rules } = priorityRules(PREFIX, d.id);
    assert.deepEqual(Object.keys(rules), ['.read', '.write', 'sdkpriority']); assert.equal(rules['.read'], false); assert.equal(rules['.write'], false);
    const area = rules.sdkpriority[PRIORITY_AREA];
    assert.deepEqual(Object.keys(area), ['ready', ...PRIORITY_PROFILES]);
    assert.deepEqual(area.ready, { [d.id]: { '.read': true } });
    for (const p of PRIORITY_PROFILES) assert.deepEqual(area[p], d.scope);
    assert.ok(!JSON.stringify(d.scope).includes('.write'), 'no document grants a write');
  }
  assert.deepEqual(DOCUMENTS.map(d => d.id), ['field', 'uid', 'named', 'value', 'exists', 'closed']);
  assert.deepEqual(DOCUMENTS[0].scope, { users: { $uid: { $field: { '.read': true } } } });
  assert.deepEqual(DOCUMENTS[2].scope, { users: { $uid: { $field: { '.read': "$field === '.priority'" } } } });
  assert.deepEqual(DOCUMENTS[3].scope, { users: { $uid: { $field: { '.read': 'data.val() === 7' } } } });
  assert.throws(() => priorityRules(PREFIX, 'nope'), /unknown priority document/);
  assert.throws(() => priorityRules('/a/__proto__', 'field'), /Invalid rules prefix/);
  assert.throws(() => priorityRules('sdkpriority', 'field'), /Invalid rules prefix/);
});

test('one profile through the shared runner: admin rows with the admin credential, reads anonymous, 400 answers are answers, rows in table order', async () => {
  const calls = [];
  const send = async (label, method, u, options = {}) => {
    calls.push({ label, method, u, ...options });
    if (label.startsWith('load-')) return answer(200, '{"status":"ok"}');
    if (label.startsWith('ready-')) return answer(200, 'null');
    if (label.startsWith('pp-') && method === 'POST') return answer(400, '{\n  "error" : "Invalid path"\n}\n');
    return answer(200, '1');
  };
  const rows = await runRulesSyntaxProfile({ send, url, scope: SCOPE, prefix: PREFIX, sleep: async () => {}, probeDelayMs: 0, table: TABLE, rulesFor: priorityRules, area: PRIORITY_AREA, suite: 'priority' });
  assert.deepEqual(rows.map(r => r.id), PRIORITY_CASES);
  assert.ok(rows.every(r => r.ok && r.outcome === 'answered' && r.suite === 'priority'));
  assert.equal(rows.find(r => r.id === 'pp-object').status, 400);
  assert.equal(calls.length, TABLE.length + DOCUMENTS.length);
  for (const c of calls) {
    const anonymous = c.label.startsWith('pr-') || c.label.startsWith('ready-');
    assert.equal(c.anonymous === true, anonymous, c.label);
  }
  assert.equal(calls.find(c => c.label === 'load-named').body, JSON.stringify(priorityRules(PREFIX, 'named')));
  assert.equal(calls.find(c => c.label === 'ready-named-1').u, `http://h/sdkpriority/${PRIORITY_AREA}/ready/named.json`);
  assert.equal(calls.find(c => c.label === 'pr-named-leaf').u, `http://h/${SCOPE}/users/u1/a/.priority.json`);
  assert.equal(calls.find(c => c.label === 'mo-dup-leaf-read').u, `http://h/${SCOPE}/mo/dup-leaf.json?format=export`);
  await assert.rejects(runRulesSyntaxProfile({ send, url, scope: 'sdkpriority/rules-syntax/r1-priority', prefix: PREFIX, table: TABLE, rulesFor: priorityRules, area: PRIORITY_AREA, suite: 'priority' }), /scope is not under the prefix/);
});

test('a refused document: its reads are not-loaded rows without a request; a write answered 5xx is unknown and stops the profile', async () => {
  const sent = [];
  const refusing = async (label, method) => { sent.push(label); return label === 'load-named' ? answer(400, 'x') : label.startsWith('load-') ? answer(200, '{"status":"ok"}') : label.startsWith('ready-') ? answer(200, 'null') : answer(method === 'GET' ? 200 : 400, '1'); };
  const rows = await runRulesSyntaxProfile({ send: refusing, url, scope: SCOPE, prefix: PREFIX, sleep: async () => {}, probeDelayMs: 0, table: TABLE, rulesFor: priorityRules, area: PRIORITY_AREA, suite: 'priority' });
  assert.deepEqual(rows.filter(r => r.outcome === 'not-loaded').map(r => r.id), ['pr-named-u1', 'pr-named-leaf', 'pr-named-u2']);
  assert.ok(!sent.some(l => l.startsWith('pr-named') || l.startsWith('ready-named')));
  assert.ok(sent.includes('pr-value-u1'));
  const failing = async (label, method) => (label === 'mo-dup-object' ? answer(503, '') : answer(method === 'GET' ? 200 : 200, '1'));
  const stopped = await runRulesSyntaxProfile({ send: failing, url, scope: SCOPE, prefix: PREFIX, sleep: async () => {}, probeDelayMs: 0, table: TABLE, rulesFor: priorityRules, area: PRIORITY_AREA, suite: 'priority' });
  assert.equal(stopped.at(-1).id, 'mo-dup-object'); assert.deepEqual(stopped.at(-1).unknown, ['mo-dup-object']); assert.equal(stopped.at(-1).ok, false);
});

// ---- the suite inside the observer run ----------------------------------------------------------------------------------------------------------
/** A fake database: Rules PUTs accepted unless refused by id; ready reads 200 for the document in effect; cases echo 200. */
async function fakeDatabase({ refuse = [], loadStatus = {} } = {}) {
  const state = { rules: BASELINE, puts: [], log: [], data: null };
  const server = createServer((req, res) => {
    let body = ''; req.on('data', d => { body += d; });
    req.on('end', () => {
      const u = new URL(req.url, 'http://x'); state.log.push({ method: req.method, path: u.pathname, search: u.search, headers: req.headers, body });
      if (u.pathname === '/.settings/rules.json') {
        if (req.method === 'PUT') { const id = body === BASELINE ? null : Object.keys(JSON.parse(body).rules.sdkpriority[PRIORITY_AREA].ready)[0]; state.puts.push(body); if (refuse.includes(id)) { res.writeHead(400).end('{\n  "error" : "1:1: x\\n"\n}\n'); return; } state.rules = body; res.writeHead(loadStatus[id] ?? 200).end('{"status":"ok"}'); }
        else res.writeHead(200).end(state.rules);
        return;
      }
      if (u.pathname === `${PREFIX}.json`) { if (req.method === 'DELETE') state.data = null; res.writeHead(200).end(req.method === 'DELETE' ? 'null' : JSON.stringify(state.data)); return; }
      const ready = /\/ready\/([a-z]+)\.json$/.exec(u.pathname);
      if (ready) { res.writeHead(state.rules.includes(`"ready":{"${ready[1]}"`) ? 200 : 401).end('null'); return; }
      if (req.method !== 'GET') state.data = 'written';
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' }).end('1');
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return { state, host: `127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } };
}
const local = host => ({ kind: 'emulator', host, namespace: 'ns', projectId: 'demo-small-observer' });

test('run --suite priority: 2 x 67 rows, prefix deleted and read null, baseline Rules restored byte-equal, the counts', async () => {
  const db = await fakeDatabase(), out = mkdtempSync(path.join(tmpdir(), 'priority-run-'));
  try {
    const { exit, result } = await run({ target: local(db.host), runId: 'TEST-PRIORITY-01', prefix: PREFIX, directCap: 260, outDir: path.join(out, 'run'), suite: 'priority', probeDelayMs: 1 });
    assert.equal(exit, 0, JSON.stringify(result)); assert.equal(result.status, 'complete'); assert.equal(result.observed, 134);
    assert.equal(expectedObservations('priority'), 134);
    assert.deepEqual(result.cleanup, { prefix: 'verified', rules: 'verified' });
    assert.equal(db.state.rules, BASELINE);
    // rules-before + prefix-before, then per profile: the 67 rows and one probe per document
    assert.deepEqual(result.counts, { direct: 2 + 2 * (67 + 6), reserve: 4, adc: 0 });
    assert.deepEqual(db.state.puts.slice(0, 6).map(b => JSON.parse(b)), DOCUMENTS.map(d => priorityRules(PREFIX, d.id)));
    const cases = db.state.log.filter(r => r.path.startsWith(`${PREFIX}/${PRIORITY_AREA}/r`) && !r.path.includes('/ready/'));
    assert.deepEqual([...new Set(cases.map(r => r.path.split('/')[3].replace(/\.json$/, '')))], PRIORITY_PROFILES);
    const reads = cases.filter(r => r.path.endsWith('/.priority.json') && r.method === 'GET');
    assert.equal(reads.length, 2 * 18);
    assert.ok(reads.every(r => r.headers.authorization === undefined && r.headers['x-goog-user-project'] === undefined));
    assert.ok(cases.filter(r => !reads.includes(r)).every(r => r.headers.authorization === 'Bearer owner'));
    // the limit parents are built for each profile's own scope
    for (const p of PRIORITY_PROFILES) assert.ok(cases.some(r => r.path === `${PREFIX}/${PRIORITY_AREA}/${p}/lg/${limitParent(`sdkpriority/${PRIORITY_AREA}/${p}`, PATH_BYTES)}.json`), p);
    assert.deepEqual(db.state.log.at(-1), { ...db.state.log.at(-1), method: 'GET', path: '/.settings/rules.json' });
  } finally { db.close(); rmSync(out, { recursive: true, force: true }); }
});

test('run --suite priority: an unknown load in round 1 ends the run before round 2; the cleanup still runs', async () => {
  const db = await fakeDatabase({ loadStatus: { uid: 503 } }), out = mkdtempSync(path.join(tmpdir(), 'priority-run-'));
  try {
    const { exit, result } = await run({ target: local(db.host), runId: 'TEST-PRIORITY-02', prefix: PREFIX, directCap: 260, outDir: path.join(out, 'run'), suite: 'priority', probeDelayMs: 1, continueOnFailure: true });
    assert.equal(exit, 3); assert.ok(result.unverified.includes('unknown REST mutation outcome: r1-priority/load-uid'), JSON.stringify(result.unverified));
    assert.ok(!db.state.log.some(r => r.path.includes('/r2-priority')), 'round 2 sent nothing');
    assert.deepEqual(result.cleanup, { prefix: 'verified', rules: 'verified' }); assert.equal(db.state.rules, BASELINE);
  } finally { db.close(); rmSync(out, { recursive: true, force: true }); }
});

test('the suite constants: cap range, deadlines above the worst probe case, the backstop, approval basis 2757 and the read-back', () => {
  const S = SUITES.priority;
  assert.equal(S.capMax, 260); assert.equal(S.basis, '2757');
  assert.ok(S.capMax >= 2 + 2 * (67 + DOCUMENTS.length * 5), 'room for five probes per document');
  assert.ok(S.profileMs >= DOCUMENTS.length * (MAX_PROBES - 1) * 2000 + 60000);
  assert.ok(S.runMs >= 2 * S.profileMs + 60000);
  assert.equal(backstopMs('priority'), S.runMs + 120000);
  assert.ok(READBACK_SUITES.includes('priority'));
  const line = sha => `- 2026-12-07 | RTDB-SMALL-OBSERVER RTDB-PRIORITY-20261207-01 | decision=APPROVE; scriptSha256=${sha}; directCap=260; adc=1; prefix=${PREFIX}; suite=priority; basis=2757 | coordinator | x`;
  const want = { runId: 'RTDB-PRIORITY-20261207-01', scriptSha256: 'a'.repeat(64), directCap: 260, prefix: PREFIX, suite: 'priority', basis: '2757' };
  checkApproval(line('a'.repeat(64)), want);
  assert.throws(() => checkApproval(line('a'.repeat(64)).replace('basis=2757', 'basis=2350'), want), /approval fields differ/);
  assert.throws(() => checkApproval(line('a'.repeat(64)).replace('suite=priority', 'suite=rules-syntax'), want), /approval fields differ/);
});

test('the production run checks the approval with basis 2757 before anything is sent', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'priority-prod-'));
  try {
    const owner = path.join(dir, 'owner.md'), sha = scriptManifest(new URL('.', import.meta.url).pathname).sha256;
    writeFileSync(owner, `- 2026-12-07 | RTDB-SMALL-OBSERVER RTDB-PRIORITY-T1 | decision=APPROVE; scriptSha256=${sha}; directCap=260; adc=1; prefix=${PREFIX}; suite=priority; basis=2350 | coordinator | x\n`);
    let sent = 0;
    const target = { kind: 'production', projectId: 'p', namespace: 'n', region: 'us-central1', paths: { owner, lease: path.join(dir, 'lease'), recording: path.join(dir, 'rec') } };
    const { exit, result } = await run({ target, runId: 'RTDB-PRIORITY-T1', prefix: PREFIX, directCap: 260, outDir: path.join(dir, 'run'), suite: 'priority' }, { fetchImpl: async () => { sent++; throw new Error('no'); }, mint: () => { throw new Error('no mint'); } });
    assert.equal(exit, 2); assert.match(result.error, /approval fields differ/); assert.equal(sent, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the read-back accepts a finished priority run', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'priority-rb-'));
  try {
    const runDir = path.join(dir, 'run'); mkdirSync(runDir);
    const sha = scriptManifest(new URL('.', import.meta.url).pathname).sha256;
    writeFileSync(path.join(runDir, 'result.json'), JSON.stringify({ target: 'production', suite: 'priority', runId: 'RTDB-PRIORITY-T2', prefix: PREFIX, endedAt: '2026-01-01T00:00:00Z', caps: { direct: 260 }, scriptSha256: sha }));
    const owner = `- 2026-12-07 | RTDB-SMALL-OBSERVER RTDB-PRIORITY-T2 | decision=APPROVE; scriptSha256=${sha}; directCap=260; adc=1; prefix=${PREFIX}; suite=priority; basis=2757 | coordinator | x\n`;
    await assert.rejects(readback({ runDir, outDir: path.join(dir, 'out'), target: {}, ledgerText: owner }, { now: () => Date.parse('2026-01-01T00:05:00Z') }), /ten minutes after/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
