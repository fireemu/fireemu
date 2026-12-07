// Reduced observations and provenance for a suite of the RTDB SDK observer run through the rules-syntax runner
// (runRulesSyntaxProfile: case rows and probe rows), named by a suite spec ({ suite, kind, cases, profiles, caseSources }). It is the
// reduction rtdb-sdk-rules-syntax-fixture.mjs makes for that suite, with the suite as a parameter; that module stays as it is
// because the closure evidence of the rules-syntax comparison pins its bytes.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

import { assertPublishable, parseJsonl } from './rtdb-sdk-small-fixture.mjs';

/** The fields a case row of the runner may carry; `kind`, `suite`, `profile` and `t` are dropped. */
export const ROW_FIELDS = ['id', 'doc', 'identity', 'ok', 'outcome', 'method', 'path', 'query', 'requestBody', 'status', 'body', 'bodyBytes', 'utf8', 'clipped', 'responseHeaders', 'unknown', 'error'];
const FAULTS = ['abort', 'error', 'profile-error', 'timeout'];
const IGNORED = ['admin-req', 'admin-res', 'admin-unknown', 'result', 'cleanup'];

/** The reduced journal of one observer run of the runner suite `spec`; `result` is its result.json. Probe rows are kept per document. */
export function reduceRunnerJournal(rows, result, spec) {
  const { suite } = spec;
  if (!Array.isArray(rows)) throw Error('journal rows must be an array');
  if (!result || typeof result !== 'object') throw Error('result.json is missing');
  if (result.suite !== suite) throw Error(`result.json suite ${result.suite} is not the ${suite} suite`);
  const profiles = spec.profiles.map(name => ({ name, rows: [], probes: {} })), faults = [];
  const profileOf = (row, what) => {
    const p = profiles.find(x => x.name === row.profile);
    if (!p) throw Error(`unknown profile ${row.profile} in a ${what} row`);
    if (row.suite !== suite) throw Error(`${what} row of suite ${row.suite} in the ${suite} profile ${p.name}`);
    return p;
  };
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw Error('journal row is not an object');
    if (row.kind === 'case') {
      const p = profileOf(row, 'case');
      if (!spec.cases.includes(row.id) || typeof row.ok !== 'boolean') throw Error(`unknown case row ${row.id}`);
      const extra = Object.keys(row).filter(k => !['t', 'kind', 'suite', 'profile', ...ROW_FIELDS].includes(k));
      if (extra.length) throw Error(`case row ${row.id} has unrecorded fields ${extra.join()}`);
      p.rows.push(Object.fromEntries(ROW_FIELDS.filter(k => Object.hasOwn(row, k)).map(k => [k, row[k]])));
    } else if (row.kind === 'probe') {
      const p = profileOf(row, 'probe');
      (p.probes[row.after] ??= []).push(row.outcome === 'answered' ? row.status : row.outcome);
    } else if (FAULTS.includes(row.kind)) faults.push({ kind: row.kind, profile: profiles.some(x => x.name === row.profile) ? row.profile : null });
    else if (!IGNORED.includes(row.kind)) throw Error(`unknown journal row kind ${row.kind}`);
  }
  const { status, observed, exit, cleanup, prefix } = result;
  return { kind: spec.kind, suite, prefix, result: { status, observed, exit, cleanup, unverified: Array.isArray(result.unverified) ? result.unverified.map(String) : ['result.json has no unverified list'] }, faults, profiles };
}

const META_FIELDS = ['recordedOn', 'bookingRow', 'closeRow', 'approvals', 'requests', 'packetSha256', 'sourceHead', 'journalSha256', 'resultSha256'];
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const present = v => v !== undefined && v !== null && v !== '' && !Number.isNaN(v) && !(Array.isArray(v) && v.length === 0);

/** The production fixture of the runner suite `spec`. */
export function buildRunnerFixture(rows, result, meta, spec) {
  if (result?.target !== 'production') throw Error('a fixture is made from a production run only');
  for (const field of META_FIELDS) if (!present(meta?.[field])) throw Error(`missing ${field}`);
  const { direct, reserve, adc, overflow = 0 } = result.counts ?? {};
  if (direct + reserve !== meta.requests) throw Error(`direct ${direct} + reserve ${reserve} is not the ledger's ${meta.requests} requests`);
  if (adc !== 1) throw Error('the run must have taken exactly one ADC token');
  if (overflow !== 0) throw Error(`the run counted ${overflow} requests over its cap (overflow)`);
  if (!Array.isArray(result.unverified) || result.unverified.length) throw Error('the run left unverified (unknown) writes');
  const reduced = reduceRunnerJournal(rows, result, spec);
  const caseSources = Object.fromEntries(spec.caseSources.map(name => [name, sha256(readFileSync(new URL(`./sdk-observer/${name}`, import.meta.url)))]));
  const provenance = {
    runId: result.runId, target: result.target, project: 'fireemu-oracle-query', instance: 'fireemu-q-rtdb2', suite: spec.suite, recordedOn: meta.recordedOn, startedAt: result.startedAt, endedAt: result.endedAt,
    scriptSha256: result.scriptSha256, sourceHead: meta.sourceHead, packetSha256: meta.packetSha256, caseSources,
    counts: { requests: meta.requests, direct, reserve, adc, overflow }, caps: result.caps, cleanup: result.cleanup, observations: result.observed,
    sandboxLedger: { booking: meta.bookingRow, close: meta.closeRow }, approvals: meta.approvals, journalSha256: meta.journalSha256, resultSha256: meta.resultSha256,
  };
  const doc = { ...reduced, provenance };
  // A SHA-256 digest is 64 hex digits and holds a run of 12 decimal digits about one time in six; it names no project, so the
  // project-number guard reads the document with every digest-shaped string masked. Everything else is checked as it is.
  assertPublishable(JSON.stringify(doc, (_key, value) => (typeof value === 'string' && /^[0-9a-f]{64}$/.test(value) ? '<sha256>' : value)));
  return doc;
}

/** The `fixture` command of the runner suite `spec`: reads a production run and writes its fixture (never over a file). */
export function fixtureMain(argv, spec) {
  const opt = n => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
  if (argv[0] !== 'fixture' || argv.length < 4) throw Error('usage: fixture <journal.jsonl> <result.json> <fixture.json> --recorded-on <date> --booking-row <n> --close-row <n> --approvals <n,n> --requests <n> --packet-sha256 <hex> --source-head <sha>');
  const [journalFile, resultFile, output] = argv.slice(1, 4), journalBytes = readFileSync(journalFile), resultBytes = readFileSync(resultFile);
  const meta = {
    recordedOn: opt('--recorded-on'), bookingRow: Number(opt('--booking-row')), closeRow: Number(opt('--close-row')), approvals: (opt('--approvals') ?? '').split(',').filter(Boolean).map(Number),
    requests: Number(opt('--requests')), packetSha256: opt('--packet-sha256'), sourceHead: opt('--source-head'), journalSha256: sha256(journalBytes), resultSha256: sha256(resultBytes),
  };
  const doc = buildRunnerFixture(parseJsonl(journalBytes.toString('utf8')), JSON.parse(resultBytes), meta, spec);
  writeFileSync(output, `${JSON.stringify(doc, null, 1)}\n`, { flag: 'wx' });
  return 0;
}

