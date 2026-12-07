// The rules-syntax suite before and after the priority suite (aedc82909) was added to the observer: the
// RTDB closure records bound to the rules-syntax suite declare that change as a lineage hop
// (spec/compatibility/closure/evidence/RTDB-sdk-*-comparison.json `toolLineage`) on the ground that it
// leaves the suite's behaviour unchanged. This test backs that claim: it runs the profile with its
// defaults (the call shape before the change) against fixed fakes and compares every request, option,
// returned row and emitted row with the trace the pre-change module produced (aedc82909^, the same
// script, sha256 below).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import { RULES_SYNTAX_AREA, runRulesSyntaxProfile } from './sdk-observer/rules-syntax-suite.mjs';

/** sha256 of the JSON trace (one-space indent) of the rules-syntax-suite.mjs at aedc82909^. */
const PRE_PRIORITY_TRACE_SHA256 = 'b8c47408ea2e80d40c02ed1132efd1ce1431ad11d0a72f8abdaefde3e9e4a9df';

const answer = (status, text = '') => ({ status, text, bodyBytes: Buffer.byteLength(text), utf8: true, clipped: false, headers: {} });
const PREFIX = '/sdkrulesyntax', SCOPE = `sdkrulesyntax/${RULES_SYNTAX_AREA}/r1-rules-syntax`;

function fakeSend({ loads = {}, probe = () => 200, onCase = () => answer(200, '1') } = {}) {
  const calls = [];
  const send = async (label, method, url, options = {}) => {
    calls.push({ label, method, url, ...options });
    if (label.startsWith('load-')) return answer(loads[label.slice(5)] ?? 200, '{"status":"ok"}');
    const ready = /^ready-([a-z]+)-(\d+)$/.exec(label);
    if (ready) return answer(probe(ready[1], Number(ready[2])), 'null');
    return onCase(label, method, url, options);
  };
  return { send, calls };
}
const url = (rel, query) => `http://h/${rel}${query ? `?${query}` : ''}`;
const SCENARIOS = {
  accepted: {},
  refused: { loads: { ioc: 400 } },
  late: { probe: (doc, attempt) => (doc === 'obk' && attempt < 3 ? 404 : 200) },
  never: { probe: doc => (doc === 'obk' ? 404 : 200) },
  denied: { onCase: label => answer(label.includes('deny') ? 401 : 200, label.includes('deny') ? '{\n  "error" : "Permission denied"\n}\n' : '"x"') },
};

/** Every request, returned row and emitted row of one profile per scenario, as the pre-change trace recorded them. */
async function trace() {
  const out = {};
  for (const [name, opts] of Object.entries(SCENARIOS)) {
    const fake = fakeSend(opts), emitted = [];
    const rows = await runRulesSyntaxProfile({ send: fake.send, url, scope: SCOPE, prefix: PREFIX, sleep: async () => {}, probeDelayMs: 0, emit: row => emitted.push(row) });
    out[name] = { calls: fake.calls, rows, emitted };
  }
  return JSON.stringify(out, null, 1);
}

test('the rules-syntax profile with its defaults sends, returns and emits what it did before the priority suite was added', async () => {
  const text = await trace();
  const counts = Object.fromEntries(Object.entries(JSON.parse(text)).map(([name, v]) => [name, [v.calls.length, v.rows.length, v.emitted.length]]));
  assert.deepEqual(counts, { accepted: [52, 43, 52], refused: [46, 43, 51], late: [54, 43, 54], never: [37, 16, 37], denied: [52, 43, 52] });
  assert.equal(createHash('sha256').update(text).digest('hex'), PRE_PRIORITY_TRACE_SHA256);
});
