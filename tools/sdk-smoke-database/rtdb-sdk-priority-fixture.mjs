// Reduced observations and provenance for the priority suite (owner 2757, RTDB-PRIORITY-20261207-01). The suite runs through the
// rules-syntax runner, so its journal reduces as that suite's does (rtdb-sdk-runner-fixture.mjs):
// per profile (r1-priority, r2-priority) the case rows in journal order with every recorded field, and the probe answers per
// document. A local run writes this reduction as journal.json; a production fixture is the reduction plus its provenance:
//
//   node rtdb-sdk-priority-fixture.mjs fixture <journal.jsonl> <result.json> <fixture.json> --recorded-on <date> --booking-row <n> --close-row <n> --approvals <n,n> --requests <n> --packet-sha256 <hex> --source-head <sha>
import { fileURLToPath } from 'node:url';

import { recordedJournal } from './rtdb-sdk-rules-fixture.mjs';
import { buildRunnerFixture, fixtureMain, reduceRunnerJournal } from './rtdb-sdk-runner-fixture.mjs';
import { PRIORITY_CASES, PRIORITY_PROFILES } from './sdk-observer/priority-suite.mjs';

export const KIND = 'rtdb-sdk-priority-journal-v1';
/** The priority suite as a runner suite spec; a fixture pins its case code (the whole observer is pinned by scriptSha256). */
export const PRIORITY = { suite: 'priority', kind: KIND, cases: PRIORITY_CASES, profiles: PRIORITY_PROFILES, caseSources: ['priority-suite.mjs'] };
export { recordedJournal };

/** The reduced journal of one observer run of the priority suite; `result` is its result.json. */
export const reducePriorityJournal = (rows, result) => reduceRunnerJournal(rows, result, PRIORITY);
/** The production fixture: the reduction of a production journal and the provenance the closure quotes. */
export const buildPriorityFixture = (rows, result, meta) => buildRunnerFixture(rows, result, meta, PRIORITY);

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try { process.exitCode = fixtureMain(process.argv.slice(2), PRIORITY); } catch (e) { console.error(`rtdb-sdk-priority-fixture: ${e.message}`); process.exitCode = 2; }
}
