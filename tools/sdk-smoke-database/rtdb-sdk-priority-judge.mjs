// The comparison of the priority suite (owner 2757, RTDB-PRIORITY-20261207-01): a local reduced journal against a recorded one
// (rtdb-sdk-priority-fixture.mjs writes both). Pure functions.
//
// Both sides run under the production prefix (PREFIX), so the limit parents, the shallow listing and the Rules documents are the
// same bytes. Per (profile, case) the judge compares the status, the body after the masks and the body byte length; the headers
// must be the four JSON headers production sent (content-length equal to the body bytes), so they are fixed by the body bytes.
// Masked (volatile) fields, nothing else:
//   - the push id of an accepted limit POST (`lg-*`, status 200): a body `{"name":"<id>"}` with a 20-character push id reads `{"name":"{pushId}"}`;
//   - the server time of `mo-child-then-sv` and its read (status 200): a 13-digit body reads `{timestamp}`.
// A body outside its mask's shape is compared as it is, so it cannot match a masked one.
//
// Verdicts: MATCH (status, masked body and body bytes equal) or MISMATCH (`differences` names status, body, bodyBytes). Every
// other outcome is NEEDS_REVIEW, with one of these reasons:
//   `recorded case: <problem>` / `local case: <problem>`  a row that is missing, out of place, not answered, not the request of
//                                                          the case table, unreadable, clipped, or without the JSON headers;
//   `recorded case answered 5xx` / `local case answered 5xx` (the local one is also listed as a defect);
//   `production rounds differ`                             the two recorded rounds give this case different masked answers.
// A run that is not complete, has unknown writes, faults, an unverified cleanup, another prefix, a probe that never answered
// 200, or profiles other than the suite's is a problem of the whole comparison: no rows are judged and it is not a match.
import { jsonHeaders } from './rtdb-sdk-rules-syntax-judge.mjs';
import { KIND } from './rtdb-sdk-priority-fixture.mjs';
import { DOCUMENTS, PRIORITY_AREA, PRIORITY_CASES, PRIORITY_PROFILES, priorityRules, priorityTable } from './sdk-observer/priority-suite.mjs';

/** The production prefix; the local entry uses the same one. */
export const PREFIX = '/sdkpriority';
export const caseCount = () => PRIORITY_PROFILES.length * PRIORITY_CASES.length;
const PUSH_BODY = /^\{"name":"-[0-9A-Za-z_-]{19}"\}$/;
const TIME_CASES = ['mo-child-then-sv', 'mo-child-then-sv-read'];
const ANSWERED = ['id', 'doc', 'identity', 'ok', 'outcome', 'method', 'path', 'query', 'requestBody', 'status', 'responseHeaders', 'body', 'bodyBytes', 'utf8', 'clipped'];

/** The case table of `profile` under the production prefix. */
export const tableOf = profile => priorityTable(`${PREFIX.slice(1)}/${PRIORITY_AREA}/${profile}`);

/** The body of an answered row with its volatile part masked. */
export function maskedBody(row) {
  if (row.status !== 200) return row.body;
  if (row.method === 'POST' && row.id.startsWith('lg-') && PUSH_BODY.test(row.body)) return '{"name":"{pushId}"}';
  if (TIME_CASES.includes(row.id) && /^\d{13}$/.test(row.body)) return '{timestamp}';
  return row.body;
}

/** A row in the shape an answered case writes, for exactly the request of the case table; returns a problem or null. */
export function shapeProblem(r, spec) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return 'missing';
  if (r.id !== spec.id) return 'missing or out of place';
  if (r.outcome !== 'answered' || r.ok !== true) return `not answered (${r.outcome})`;
  if (JSON.stringify(Object.keys(r).sort()) !== JSON.stringify([...ANSWERED].sort())) return 'fields are not the recorded ones';
  // A load is the Rules document of the production prefix at the database's `.settings/rules.json`; every other path is in the scope.
  const isLoad = spec.id.startsWith('load-');
  const body = isLoad ? JSON.stringify(priorityRules(PREFIX, spec.doc)) : (spec.body ?? null), path = isLoad ? spec.path : `{scope}${spec.path}`;
  if (r.doc !== spec.doc || r.identity !== spec.identity || r.method !== spec.method || r.path !== path || r.query !== spec.query || r.requestBody !== body) return 'not the request of the case table';
  if (!Number.isSafeInteger(r.status) || r.status < 100 || r.status > 599) return 'status';
  if (typeof r.body !== 'string' || r.bodyBytes !== Buffer.byteLength(r.body)) return 'body';
  if (r.utf8 !== true) return 'body is not UTF-8';
  if (r.clipped !== false) return 'body was clipped';
  if (!jsonHeaders(r.responseHeaders, r.bodyBytes)) return 'not the JSON headers production sent';
  return null;
}

const answerOf = r => JSON.stringify([r.status, maskedBody(r), r.bodyBytes]);
const needsReview = (reason, extra = {}) => ({ verdict: 'NEEDS_REVIEW', reason, differences: [], ...extra });

/** One case: `production` the recorded row, `other` the recorded row of the other round, `local` the local row. */
export function judgeCase(production, other, local, spec) {
  const p = shapeProblem(production, spec);
  if (p) return needsReview(`recorded case: ${p}`);
  if (production.status >= 500) return needsReview('recorded case answered 5xx');
  const o = shapeProblem(other, spec);
  if (o || answerOf(production) !== answerOf(other)) return needsReview('production rounds differ');
  const l = shapeProblem(local, spec);
  if (l) return needsReview(`local case: ${l}`);
  if (local.status >= 500) return needsReview('local case answered 5xx', { defect: 'local 5xx' });
  const differences = [];
  if (local.status !== production.status) differences.push('status');
  if (maskedBody(local) !== maskedBody(production)) differences.push('body');
  if (local.bodyBytes !== production.bodyBytes) differences.push('bodyBytes');
  return differences.length ? { verdict: 'MISMATCH', reason: 'status or body differs', differences } : { verdict: 'MATCH', reason: '', differences };
}

/** The problems that keep a reduced run from being judged at all. */
export function runProblems(side, d) {
  const problems = [];
  if (d?.kind !== KIND || d.suite !== 'priority') return [`${side}: not a reduced priority journal`];
  if (d.prefix !== PREFIX) problems.push(`${side}: prefix ${d.prefix} is not ${PREFIX}`);
  const r = d.result ?? {};
  if (r.status !== 'complete' || r.exit !== 0 || r.observed !== caseCount()) problems.push(`${side}: the run is not complete`);
  if (r.cleanup?.prefix !== 'verified' || r.cleanup?.rules !== 'verified') problems.push(`${side}: the cleanup is not verified`);
  if (!Array.isArray(r.unverified) || r.unverified.length) problems.push(`${side}: unknown outcomes: ${JSON.stringify(r.unverified)}`);
  if (!Array.isArray(d.faults) || d.faults.length) problems.push(`${side}: the journal records faults`);
  if (!Array.isArray(d.profiles) || JSON.stringify(d.profiles.map(p => p?.name)) !== JSON.stringify(PRIORITY_PROFILES)) return [...problems, `${side}: profiles are not the priority profiles`];
  for (const p of d.profiles) {
    if (!Array.isArray(p.rows) || p.rows.length !== PRIORITY_CASES.length) problems.push(`${side}: ${p.name}: a case row is missing or extra`);
    if (DOCUMENTS.some(doc => p.probes?.[doc.id]?.at(-1) !== 200)) problems.push(`${side}: ${p.name}: a Rules document was never read back ready`);
  }
  return problems;
}

/** The whole comparison: a match only when every case of both profiles matches and both runs are complete and clean. */
export function summarize(production, local) {
  const counts = { MATCH: 0, MISMATCH: 0, NEEDS_REVIEW: 0 };
  const problems = [...runProblems('production', production), ...runProblems('local', local)];
  if (problems.length) return { match: false, counts, problems, rows: [], defects: [] };
  const rows = [];
  for (const [i, profile] of PRIORITY_PROFILES.entries()) {
    for (const [j, spec] of tableOf(profile).entries()) {
      const judged = judgeCase(production.profiles[i].rows[j], production.profiles[1 - i].rows[j], local.profiles[i].rows[j], spec);
      counts[judged.verdict]++;
      rows.push({ profile, case: spec.id, ...judged });
    }
  }
  const defects = rows.filter(r => r.defect).map(r => `${r.profile}/${r.case}: ${r.defect}`);
  return { match: counts.MATCH === caseCount(), counts, problems, rows, defects };
}
