#!/usr/bin/env node
// node scripts/pict-check.mjs MODEL SEEDS TABLE
// Checks a PICT-generated table:
//   1. every mandatory seed row (SEEDS) is in TABLE (an empty seed cell matches any value),
//   2. every TABLE row is valid under MODEL, constraints included
//      (each row is fed back to PICT as the only /e: seed; PICT keeps it only when valid),
//   3. TABLE covers every value pair that PICT's own 2-wise table for MODEL covers
//      (PICT's 2-wise output covers all pairs allowed by the constraints).
// It skips the exhaustive /o:max enumeration, which does not finish for large models.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const [model, seeds, table] = process.argv.slice(2);
if (!table) {
  console.error('Usage: pict-check.mjs MODEL SEEDS TABLE');
  process.exit(2);
}
const lines = text => text.replace(/^﻿/, '').trim().split(/\r?\n/);
const read = path => lines(readFileSync(path, 'utf8'));
const runPict = args => {
  const r = spawnSync('pict', [model, ...args], { encoding: 'utf8', maxBuffer: 1 << 28 });
  assert.equal(r.status, 0, r.error?.message ?? r.stderr);
  return lines(r.stdout);
};

const [header, ...rows] = read(table);
const [seedHeader, ...required] = read(seeds);
assert.equal(header, seedHeader, 'Seed header must match the generated table header');
// A seed may be partial: an empty cell matches any value, as in PICT's /e: seeding.
const split = row => row.split('\t').map(v => v.trim());
const tableCells = rows.map(split);
for (const seed of required) {
  const want = split(seed);
  assert.ok(tableCells.some(cells => want.every((v, i) => v === '' || v === cells[i])), `Missing mandatory case: ${seed}`);
}

// Feed each row back as the only seed: PICT keeps a seed row only when it satisfies the model.
const dir = mkdtempSync(join(tmpdir(), 'pict-check-'));
try {
  const seedFile = join(dir, 'row.tsv');
  for (const row of rows) {
    writeFileSync(seedFile, `${header}\n${row}\n`);
    const [validHeader, ...out] = runPict([`/e:${seedFile}`, '/o:1']);
    assert.equal(header, validHeader, 'Table header must match the model');
    assert.ok(out.includes(row), `Invalid case (violates the model or its constraints): ${row}`);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

const names = header.split('\t');
const pairs = tableRows => {
  const result = new Set();
  for (const row of tableRows) {
    const v = row.split('\t');
    for (let a = 0; a < v.length; a++) for (let b = a + 1; b < v.length; b++) result.add(`${a}\u0001${b}\u0001${v[a]}\u0001${v[b]}`);
  }
  return result;
};
const [, ...reference] = runPict(['/o:2']);
const expected = pairs(reference);
const got = pairs(rows);
const missing = [...expected].filter(p => !got.has(p));
assert.equal(missing.length, 0, `Missing ${missing.length} valid pairs, e.g. ${missing.slice(0, 3).map(p => {
  const [a, b, x, y] = p.split('\u0001');
  return `${names[a]}=${x}/${names[b]}=${y}`;
}).join(', ')}`);
console.log(`pict-check: ${rows.length} rows are valid, cover ${expected.size} valid pairs, and include ${required.length} required cases`);
