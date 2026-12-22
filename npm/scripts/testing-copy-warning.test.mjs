import assert from 'node:assert/strict';
import { mkdir, mkdtemp, realpath, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createTestWorld } from '../fireemu/testing.mjs';
import { copyWarning, formatSnapshotBytes, functionsCopyWarning, warnFunctionsCopy } from '../fireemu/testing-copy-warning.mjs';
import { removeSnapshotTree, snapshotInputs } from '../fireemu/testing-snapshot.mjs';

const MiB = 1024 * 1024;
const tree = overrides => ({ files: 1, bytes: 1, elapsedMs: 0, symlinkable: true, forFunctions: true, ...overrides });

function withLimits(t, limits) {
  const saved = { ...copyWarning };
  Object.assign(copyWarning, { shown: false }, limits);
  t.after(() => Object.assign(copyWarning, saved));
}

function captureStderr(t) {
  const lines = [];
  t.mock.method(process.stderr, 'write', text => { lines.push(String(text)); return true; });
  return () => lines.filter(line => line.includes('functionsSnapshotMode'));
}

test('the documented limits are the defaults, and only a copy above one of them warns', () => {
  assert.deepEqual(copyWarning, { maxFiles: 5000, maxBytes: 100 * MiB, maxMs: 2000, shown: false });
  for (const [name, atLimit] of [['files', 5000], ['bytes', 100 * MiB], ['elapsedMs', 2000]]) {
    assert.equal(functionsCopyWarning('copy', [tree({ [name]: atLimit })]), undefined, `${name} at the limit`);
    assert.ok(functionsCopyWarning('copy', [tree({ [name]: atLimit + 1 })]), `${name} above the limit`);
  }
  assert.equal(functionsCopyWarning('copy', []), undefined);
});

test('the warning names the total cost of the Functions trees and the faster mode', () => {
  assert.equal(
    functionsCopyWarning('copy', [
      tree({ files: 1000, bytes: MiB, elapsedMs: 250, symlinkable: false }),
      tree({ files: 5000, bytes: 2 * MiB, elapsedMs: 1000 }),
      tree({ files: 90_000, bytes: 900 * MiB, elapsedMs: 9000, forFunctions: false }),
    ]),
    'fireemu: functionsSnapshotMode "copy" copied 6000 files (3.0 MiB) in 1.3s; set functionsSnapshotMode: "symlink-deps" for faster world creation in monorepos.',
  );
});

test('sizes change unit at each power of 1024', () => {
  assert.deepEqual(
    [0, 1023, 1024, MiB - 1, MiB, 1024 * MiB - 1, 1024 * MiB, 2560 * MiB].map(formatSnapshotBytes),
    ['0 B', '1023 B', '1.0 KiB', '1024.0 KiB', '1.0 MiB', '1024.0 MiB', '1.00 GiB', '2.50 GiB'],
  );
});

test('trees that no Functions snapshot mode affects do not warn', () => {
  assert.equal(functionsCopyWarning('copy', [tree({ files: 90_000, forFunctions: false })]), undefined);
  for (const mode of ['symlink-deps', 'in-place']) assert.equal(functionsCopyWarning(mode, [tree({ files: 90_000 })]), undefined, mode);
});

test('a large copy without dependency directories does not recommend linking them', () => {
  const message = functionsCopyWarning('copy', [tree({ files: 6000, symlinkable: false })]);
  assert.match(message, /copied 6000 files/);
  assert.match(message, /remove unused files from the Functions source or set functionsSnapshotMode: "in-place"/);
  assert.doesNotMatch(message, /symlink-deps/);
});

test('one process prints the warning once, and a cheap copy does not use it up', t => {
  withLimits(t, {});
  const warnings = captureStderr(t);
  warnFunctionsCopy('copy', [tree()]);
  assert.equal(warnings().length, 0);
  warnFunctionsCopy('copy', [tree({ files: 6000 })]);
  warnFunctionsCopy('copy', [tree({ files: 7000 })]);
  assert.equal(warnings().length, 1);
  assert.match(warnings()[0], /copied 6000 files .*\n$/);
});

async function monorepo(t) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'fireemu-world-copy-warning-')));
  t.after(() => removeSnapshotTree(root));
  const paths = { root, functions: join(root, 'packages', 'functions'), modules: join(root, 'node_modules'), external: join(root, 'external', 'node_modules', 'linked'), global: join(root, 'global') };
  await mkdir(paths.functions, { recursive: true });
  await mkdir(join(paths.modules, 'package'), { recursive: true });
  await mkdir(paths.external, { recursive: true });
  await mkdir(join(paths.global, 'tool'), { recursive: true });
  await writeFile(join(paths.functions, 'index.js'), 'exports.ok = 1;');
  await writeFile(join(paths.modules, 'package', 'index.js'), 'module.exports = 1;');
  await writeFile(join(paths.external, 'index.js'), 'module.exports = 2;');
  await symlink(paths.external, join(paths.modules, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
  for (let index = 0; index < 20; index++) await writeFile(join(paths.global, 'tool', `${index}.js`), '');
  return paths;
}

test('a snapshot attributes the source, ancestor and linked dependencies to Functions, and NODE_PATH and imports to neither', async t => {
  const paths = await monorepo(t);
  const world = join(paths.root, 'world');
  await mkdir(world);
  const seed = join(paths.root, 'seed');
  await mkdir(seed);
  await writeFile(join(seed, 'data.json'), '{}');
  const progress = { trees: [] };
  await snapshotInputs({ cwd: paths.root, functionsSource: paths.functions, import: seed, env: { NODE_PATH: paths.global } }, world, undefined, progress);
  assert.deepEqual(
    progress.trees.map(({ kind, files, forFunctions }) => [kind, files, forFunctions]),
    [
      ['functions source', 1, true],
      ['ancestor node_modules', 1, true],
      ['linked dependency', 1, true],
      ['NODE_PATH', 20, false],
      ['import seed', 1, false],
    ],
  );
});

test('createTestWorld warns once across worlds in copy mode, and never for the other modes', async t => {
  const paths = await monorepo(t);
  withLimits(t, { maxFiles: 2 });
  const warnings = captureStderr(t);
  // Node is not a fireemu daemon: each creation fails after the snapshot, which is what prints the warning.
  const create = functionsSnapshotMode => assert.rejects(createTestWorld({
    cwd: paths.root, functionsSource: paths.functions, functionsSnapshotMode, services: ['functions'],
    env: { ...process.env, NODE_PATH: '' }, binaryPath: process.execPath, tempRoot: tmpdir(),
  }), /could not start test world/);
  await create('symlink-deps');
  await create('in-place');
  assert.deepEqual(warnings(), []);
  await create(undefined);
  await create('copy');
  assert.equal(warnings().length, 1);
  assert.match(warnings()[0], /^fireemu: functionsSnapshotMode "copy" copied 3 files \(\d+ B\) in \d+\.\ds; set functionsSnapshotMode: "symlink-deps" for faster world creation in monorepos\.\n$/);
});
