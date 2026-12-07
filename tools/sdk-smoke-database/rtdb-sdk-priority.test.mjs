// node --test rtdb-sdk-priority.test.mjs: the priority suite's reduction and fixture (rtdb-sdk-priority-fixture.mjs), its judge
// (rtdb-sdk-priority-judge.mjs) and its local entry (rtdb-sdk-priority.mjs). The rows are the recorded production rows of
// RTDB-PRIORITY-20261207-01 (fixtures/production-sdk-priority.json), changed one field at a time.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { KIND, PRIORITY, buildPriorityFixture, recordedJournal, reducePriorityJournal } from './rtdb-sdk-priority-fixture.mjs';
import { PREFIX, caseCount, judgeCase, maskedBody, summarize, tableOf } from './rtdb-sdk-priority-judge.mjs';
import { LOCAL_DIRECT_CAP, daemonConfig, execPlan, finish } from './rtdb-sdk-priority.mjs';
import { PRIORITY_CASES, PRIORITY_PROFILES } from './sdk-observer/priority-suite.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const read = name => JSON.parse(readFileSync(path.join(here, 'fixtures', name), 'utf8'));
const FIXTURE = read('production-sdk-priority.json');
const PRODUCTION = recordedJournal(FIXTURE);
const local = profile => read(`closure-sdk-priority-${profile}.json`);
const RESULT = { suite: 'priority', prefix: PREFIX, status: 'complete', observed: 134, exit: 0, cleanup: { prefix: 'verified', rules: 'verified' }, unverified: [] };

/** The journal rows an observer run writes for a reduction (case and probe rows, then the result row). */
function rawRows(doc) {
  const rows = [];
  for (const p of doc.profiles) {
    for (const r of p.rows) rows.push({ t: 't', kind: 'case', suite: 'priority', profile: p.name, ...r });
    for (const [after, answers] of Object.entries(p.probes)) for (const [i, status] of answers.entries()) rows.push({ t: 't', kind: 'probe', suite: 'priority', profile: p.name, after, attempt: i + 1, outcome: 'answered', status, ready: status === 200 });
  }
  rows.push({ t: 't', kind: 'admin-req' }, { t: 't', kind: 'result' });
  return rows;
}
/** The production reduction with `change(row, profile)` applied to the rows of `ids` (both profiles unless `profiles` says). */
function changed(ids, change, profiles = PRIORITY_PROFILES, doc = PRODUCTION) {
  const copy = structuredClone(doc);
  for (const p of copy.profiles) if (profiles.includes(p.name)) p.rows = p.rows.map(r => (ids.includes(r.id) ? change(structuredClone(r), p.name) : r));
  return copy;
}
const verdicts = s => s.rows.filter(r => r.verdict !== 'MATCH').map(r => `${r.profile} ${r.case} ${r.verdict} ${r.reason}${r.differences.length ? ` (${r.differences.join(',')})` : ''}`);

// ---- the production fixture ---------------------------------------------------------------------------------------------------

test('the production fixture: 134 rows of a clean run, both rounds alike, the provenance of the run and the case code it ran', () => {
  assert.equal(FIXTURE.kind, KIND); assert.equal(FIXTURE.suite, 'priority'); assert.equal(FIXTURE.prefix, PREFIX);
  assert.deepEqual(FIXTURE.result, { status: 'complete', observed: 134, exit: 0, cleanup: { prefix: 'verified', rules: 'verified' }, unverified: [] });
  assert.deepEqual(FIXTURE.faults, []);
  assert.deepEqual(FIXTURE.profiles.map(p => [p.name, p.rows.map(r => r.id)]), PRIORITY_PROFILES.map(name => [name, PRIORITY_CASES]));
  assert.equal(PRIORITY_CASES.length * 2, 134);
  const p = FIXTURE.provenance;
  assert.deepEqual([p.runId, p.target, p.suite, p.recordedOn, p.counts, p.sandboxLedger, p.approvals], ['RTDB-PRIORITY-20261207-01', 'production', 'priority', '2026-12-07', { requests: 154, direct: 150, reserve: 4, adc: 1, overflow: 0 }, { booking: 1513, close: 1514 }, [2760, 2761, 2762]]);
  // The fixture pins the case code that ran in production: the suite must not change under it.
  assert.deepEqual(p.caseSources, { 'priority-suite.mjs': createHash('sha256').update(readFileSync(path.join(here, 'sdk-observer', 'priority-suite.mjs'))).digest('hex') });
  const s = summarize(PRODUCTION, PRODUCTION);
  assert.deepEqual([s.match, s.counts, s.problems], [true, { MATCH: 134, MISMATCH: 0, NEEDS_REVIEW: 0 }, []], 'the two rounds agree');
});

test('the reduction refuses a row it cannot place, and keeps probes per document', () => {
  const rows = rawRows(PRODUCTION);
  assert.deepEqual(reducePriorityJournal(rows, RESULT).profiles, PRODUCTION.profiles);
  assert.throws(() => reducePriorityJournal(rows, { ...RESULT, suite: 'rules-syntax' }), /not the priority suite/);
  assert.throws(() => reducePriorityJournal([...rows, { kind: 'case', suite: 'priority', profile: 'r3-priority', id: 'seed', ok: true }], RESULT), /unknown profile r3-priority/);
  assert.throws(() => reducePriorityJournal([...rows, { kind: 'case', suite: 'rules-syntax', profile: 'r1-priority', id: 'seed', ok: true }], RESULT), /suite rules-syntax/);
  assert.throws(() => reducePriorityJournal([...rows, { kind: 'case', suite: 'priority', profile: 'r1-priority', id: 'lex-x', ok: true }], RESULT), /unknown case row lex-x/);
  assert.throws(() => reducePriorityJournal([...rows, { kind: 'case', suite: 'priority', profile: 'r1-priority', id: 'seed', ok: true, extra: 1 }], RESULT), /unrecorded fields extra/);
  assert.throws(() => reducePriorityJournal([...rows, { kind: 'surprise' }], RESULT), /unknown journal row kind surprise/);
  const faulted = reducePriorityJournal([...rows, { kind: 'timeout', profile: 'r1-priority' }], RESULT);
  assert.deepEqual(faulted.faults, [{ kind: 'timeout', profile: 'r1-priority' }]);
});

test('the fixture is built from a production run only, with its provenance, one ADC, no overflow, no unknown write, nothing unpublishable', () => {
  const rows = rawRows(PRODUCTION), prod = { ...RESULT, target: 'production', counts: { direct: 150, reserve: 4, adc: 1 } };
  const meta = { recordedOn: '2026-12-07', bookingRow: 1, closeRow: 2, approvals: [3], requests: 154, packetSha256: 'a'.repeat(64), sourceHead: 'b'.repeat(40), journalSha256: 'c'.repeat(64), resultSha256: 'd'.repeat(64) };
  const doc = buildPriorityFixture(rows, prod, meta);
  assert.equal(doc.provenance.suite, 'priority'); assert.deepEqual(recordedJournal(doc), PRODUCTION);
  assert.deepEqual(doc.provenance.caseSources, FIXTURE.provenance.caseSources, 'the builder pins the case code it reads');
  assert.throws(() => buildPriorityFixture(rows, { ...prod, target: 'emulator' }, meta), /production run only/);
  assert.throws(() => buildPriorityFixture(rows, prod, { ...meta, packetSha256: undefined }), /missing packetSha256/);
  assert.throws(() => buildPriorityFixture(rows, prod, { ...meta, requests: 153 }), /ledger's 153/);
  assert.throws(() => buildPriorityFixture(rows, { ...prod, counts: { direct: 150, reserve: 4, adc: 0 } }, meta), /exactly one ADC/);
  assert.throws(() => buildPriorityFixture(rows, { ...prod, unverified: ['seed'] }, meta), /unverified/);
  const leaky = rawRows(changed(['pp-read'], r => ({ ...r, body: '{"k":123456789012}' })));
  assert.throws(() => buildPriorityFixture(leaky, prod, meta), /12-digit number/);
  assert.deepEqual(PRIORITY.caseSources, ['priority-suite.mjs']);
});

// ---- the judge ----------------------------------------------------------------------------------------------------------------

test('the committed local runs of the strict-fix head match production in every row, in both profiles', () => {
  for (const profile of ['strict', 'emulator']) {
    const s = summarize(PRODUCTION, local(profile));
    assert.deepEqual([s.match, s.counts, s.problems, s.defects, verdicts(s)], [true, { MATCH: 134, MISMATCH: 0, NEEDS_REVIEW: 0 }, [], [], []], profile);
  }
});

test('masks: only a push id of an accepted limit POST and the server time of the .sv rows; any other change is a mismatch', () => {
  const lg = PRODUCTION.profiles[0].rows.find(r => r.id === 'lg-766-member'), sv = PRODUCTION.profiles[0].rows.find(r => r.id === 'mo-child-then-sv');
  assert.equal(maskedBody(lg), '{"name":"{pushId}"}'); assert.equal(maskedBody(sv), '{timestamp}');
  assert.equal(maskedBody({ ...lg, id: 'seed' }), lg.body, 'no push mask outside the limit rows');
  assert.equal(maskedBody({ ...lg, status: 400 }), lg.body); assert.equal(maskedBody({ ...sv, status: 400 }), sv.body);
  assert.equal(maskedBody({ ...sv, id: 'mo-dup-leaf' }), sv.body, 'no time mask outside the .sv rows');
  const otherId = changed(['lg-766-member', 'lg-768-null'], r => ({ ...r, body: '{"name":"-AAAAAAAAAAAAAAAAAAA"}' }), PRIORITY_PROFILES, local('strict'));
  const otherTime = changed(['mo-child-then-sv', 'mo-child-then-sv-read'], r => ({ ...r, body: '1000000000000' }), PRIORITY_PROFILES, local('strict'));
  assert.equal(summarize(PRODUCTION, otherId).match, true); assert.equal(summarize(PRODUCTION, otherTime).match, true);
  const shortId = changed(['lg-766-member'], r => ({ ...r, body: '{"name":"-AAAAAAAAAAAAAAAAA"}', bodyBytes: 29, responseHeaders: { ...r.responseHeaders, 'content-length': '29' } }), ['r1-priority'], local('strict'));
  assert.deepEqual(verdicts(summarize(PRODUCTION, shortId)), ['r1-priority lg-766-member MISMATCH status or body differs (body,bodyBytes)']);
  const shortTime = changed(['mo-child-then-sv'], r => ({ ...r, body: '100000000000', bodyBytes: 12, responseHeaders: { ...r.responseHeaders, 'content-length': '12' } }), ['r1-priority'], local('strict'));
  assert.deepEqual(verdicts(summarize(PRODUCTION, shortTime)), ['r1-priority mo-child-then-sv MISMATCH status or body differs (body,bodyBytes)']);
});

test('a mismatch names status, body and body bytes: the v0.79.0 strict answers are mismatches', () => {
  const denied = '{\n  "error" : "Permission denied"\n}\n';
  const old = changed(['pr-field-u1'], r => ({ ...r, status: 401, body: denied, bodyBytes: 36, responseHeaders: { ...r.responseHeaders, 'content-length': '36' } }), ['r2-priority'], local('strict'));
  assert.deepEqual(verdicts(summarize(PRODUCTION, old)), ['r2-priority pr-field-u1 MISMATCH status or body differs (status,body,bodyBytes)']);
  const status = changed(['pp-read'], r => ({ ...r, status: 201 }), ['r1-priority'], local('emulator'));
  assert.deepEqual(verdicts(summarize(PRODUCTION, status)), ['r1-priority pp-read MISMATCH status or body differs (status)']);
  const body = changed(['mo-dup-leaf'], r => ({ ...r, body: '{"a":3}' }), ['r1-priority'], local('emulator'));
  assert.deepEqual(verdicts(summarize(PRODUCTION, body)), ['r1-priority mo-dup-leaf MISMATCH status or body differs (body)']);
  const s = summarize(PRODUCTION, body); assert.deepEqual([s.match, s.counts], [false, { MATCH: 133, MISMATCH: 1, NEEDS_REVIEW: 0 }]);
});

test('every NEEDS_REVIEW reason, on the recorded and on the local side', () => {
  const spec = tableOf('r1-priority')[1], row = PRODUCTION.profiles[0].rows[1], other = PRODUCTION.profiles[1].rows[1];
  const review = (p, o, l) => { const j = judgeCase(p, o, l, spec); return `${j.verdict}: ${j.reason}${j.defect ? ` [${j.defect}]` : ''}`; };
  const cases = [
    [() => undefined, 'missing'], [r => ({ ...r, id: 'pp-number' }), 'missing or out of place'], [r => ({ ...r, outcome: 'unknown-status', ok: false }), 'not answered (unknown-status)'],
    [r => ({ ...r, extra: 1 }), 'fields are not the recorded ones'], [r => ({ ...r, requestBody: '{}' }), 'not the request of the case table'],
    [r => ({ ...r, path: '/pp/.priority.json' }), 'not the request of the case table'], [r => ({ ...r, query: 'x=1' }), 'not the request of the case table'],
    [r => ({ ...r, identity: 'anonymous' }), 'not the request of the case table'], [r => ({ ...r, doc: 'field' }), 'not the request of the case table'], [r => ({ ...r, method: 'PUT' }), 'not the request of the case table'],
    [r => ({ ...r, status: 99 }), 'status'], [r => ({ ...r, status: 600 }), 'status'], [r => ({ ...r, bodyBytes: r.bodyBytes + 1 }), 'body'],
    [r => ({ ...r, utf8: false }), 'body is not UTF-8'], [r => ({ ...r, clipped: true }), 'body was clipped'],
    [r => ({ ...r, responseHeaders: { ...r.responseHeaders, etag: 'x' } }), 'not the JSON headers production sent'],
    [r => ({ ...r, responseHeaders: { ...r.responseHeaders, 'content-length': '30' } }), 'not the JSON headers production sent'],
  ];
  assert.equal(review(row, other, row), 'MATCH: ');
  for (const [change, problem] of cases) {
    assert.equal(review(change(structuredClone(row)), other, row), `NEEDS_REVIEW: recorded case: ${problem}`, problem);
    assert.equal(review(row, other, change(structuredClone(row))), `NEEDS_REVIEW: local case: ${problem}`, problem);
  }
  assert.equal(review(row, { ...other, body: '{}', bodyBytes: 2, responseHeaders: { ...other.responseHeaders, 'content-length': '2' } }, row), 'NEEDS_REVIEW: production rounds differ');
  assert.equal(review(row, { ...other, clipped: true }, row), 'NEEDS_REVIEW: production rounds differ');
  // In the whole comparison each round is checked against the other: a recorded round that differs puts both rounds in review.
  const split = changed(['mo-dup-leaf'], r => ({ ...r, body: '{"a":1}' }), ['r2-priority']);
  assert.deepEqual(verdicts(summarize(split, local('strict'))), ['r1-priority mo-dup-leaf NEEDS_REVIEW production rounds differ', 'r2-priority mo-dup-leaf NEEDS_REVIEW production rounds differ']);
  const failed = { ...row, status: 503 };
  assert.equal(review(failed, failed, row), 'NEEDS_REVIEW: recorded case answered 5xx');
  assert.equal(review(row, other, failed), 'NEEDS_REVIEW: local case answered 5xx [local 5xx]');
  const s = summarize(PRODUCTION, changed(['pp-object'], r => ({ ...r, status: 500 }), ['r1-priority'], local('strict')));
  assert.deepEqual([s.match, s.counts.NEEDS_REVIEW, s.defects], [false, 1, ['r1-priority/pp-object: local 5xx']]);
});

test('a run that is not complete and clean is not judged at all', () => {
  const doc = local('strict'), with_ = f => { const d = structuredClone(doc); f(d); return d; };
  const problems = [
    [d => { d.kind = 'x'; }, 'local: not a reduced priority journal'], [d => { d.suite = 'rest'; }, 'local: not a reduced priority journal'],
    [d => { d.prefix = '/sdkpriorit2'; }, 'local: prefix /sdkpriorit2 is not /sdkpriority'], [d => { d.result.status = 'aborted'; }, 'local: the run is not complete'],
    [d => { d.result.exit = 1; }, 'local: the run is not complete'], [d => { d.result.observed = 133; }, 'local: the run is not complete'],
    [d => { d.result.cleanup.rules = 'unknown'; }, 'local: the cleanup is not verified'], [d => { d.result.cleanup.prefix = 'unknown'; }, 'local: the cleanup is not verified'],
    [d => { d.result.unverified = ['seed']; }, 'local: unknown outcomes: ["seed"]'], [d => { d.faults = [{ kind: 'timeout', profile: null }]; }, 'local: the journal records faults'],
    [d => { d.profiles.reverse(); }, 'local: profiles are not the priority profiles'], [d => { d.profiles[1].rows.pop(); }, 'local: r2-priority: a case row is missing or extra'],
    [d => { d.profiles[0].probes.closed = [404]; }, 'local: r1-priority: a Rules document was never read back ready'],
    [d => { delete d.profiles[0].probes.uid; }, 'local: r1-priority: a Rules document was never read back ready'],
  ];
  for (const [f, problem] of problems) {
    const s = summarize(PRODUCTION, with_(f));
    assert.deepEqual([s.match, s.problems, s.rows, s.counts.MATCH], [false, [problem], [], 0], problem);
    assert.deepEqual(summarize(with_(f), PRODUCTION).problems, [problem.replace('local', 'production')], problem);
  }
  assert.deepEqual(summarize(PRODUCTION, null).problems, ['local: not a reduced priority journal']);
});

// ---- the local entry ----------------------------------------------------------------------------------------------------------

test('the exec plan runs the observer priority suite on loopback under the production prefix; finish writes once', () => {
  assert.equal(daemonConfig('emulator').profile, 'emulator'); assert.throws(() => daemonConfig('x'), /strict or emulator/);
  const plan = execPlan('/bin/fireemu', '/out/config.json', '/out/observer', 'LOCAL-SDK-PRIORITY-1'), command = plan.slice(plan.indexOf('--') + 1);
  const arg = n => command[command.indexOf(n) + 1];
  assert.deepEqual(plan.slice(0, 7), ['/bin/fireemu', 'exec', '--no-config-discovery', '--config', '/out/config.json', '--only', 'database']);
  assert.deepEqual([arg('--target'), arg('--suite'), arg('--direct-cap'), arg('--prefix'), arg('--out'), arg('--run-id')], ['emulator', 'priority', '190', '/sdkpriority', '/out/observer', 'LOCAL-SDK-PRIORITY-1']);
  assert.equal(LOCAL_DIRECT_CAP, 190); assert.equal(caseCount(), 134);
  const dir = mkdtempSync(path.join(tmpdir(), 'priority-finish-'));
  try {
    mkdirSync(path.join(dir, 'observer'));
    writeFileSync(path.join(dir, 'observer', 'journal.jsonl'), `${rawRows(local('strict')).map(r => JSON.stringify(r)).join('\n')}\n`);
    writeFileSync(path.join(dir, 'observer', 'result.json'), JSON.stringify(RESULT));
    const s = finish(dir, PRODUCTION);
    assert.deepEqual([s.match, s.counts], [true, { MATCH: 134, MISMATCH: 0, NEEDS_REVIEW: 0 }]);
    assert.deepEqual(JSON.parse(readFileSync(path.join(dir, 'journal.json'), 'utf8')), local('strict'));
    assert.throws(() => finish(dir), /EEXIST/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// Opt-in: FIREEMU_BIN=<fireemu binary> runs the suite locally in both profiles against the production fixture.
test('live: both profiles on a real fireemu (FIREEMU_BIN) match production in all 134 rows', { skip: !process.env.FIREEMU_BIN, timeout: 10 * 60 * 1000 }, async () => {
  const { spawnSync } = await import('node:child_process');
  const dir = mkdtempSync(path.join(tmpdir(), 'sdk-priority-live-'));
  try {
    for (const profile of ['strict', 'emulator']) {
      const out = path.join(dir, profile);
      const r = spawnSync(process.execPath, [path.join(here, 'rtdb-sdk-priority.mjs'), 'local', '--fireemu', process.env.FIREEMU_BIN, '--out', out, '--profile', profile, '--against', path.join(here, 'fixtures', 'production-sdk-priority.json')], { encoding: 'utf8', timeout: 5 * 60 * 1000 });
      assert.equal(r.status, 0, `${profile}: ${r.stdout}${r.stderr}`);
      assert.deepEqual(JSON.parse(readFileSync(path.join(out, 'comparison.json'), 'utf8')).counts, { MATCH: 134, MISMATCH: 0, NEEDS_REVIEW: 0 }, profile);
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
