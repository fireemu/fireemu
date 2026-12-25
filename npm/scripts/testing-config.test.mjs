import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { configKeys, normalizeInlineConfig } from '../fireemu/testing-config.mjs';
import { snapshotInputs, prepareGeneration } from '../fireemu/testing-snapshot.mjs';

const binaryPath = process.env.FIREEMU_TEST_BINARY;
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'fireemu-config-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const cwd = join(root, 'project');
  const world = join(root, 'world');
  await mkdir(cwd);
  await mkdir(world);
  return { root, cwd, world };
}

for (const extension of ['toml', 'TOML', 'json']) {
  test(`snapshot reads ${extension} config and retains creation inputs`, { skip: extension !== 'json' && !binaryPath }, async t => {
    const { root, cwd, world } = await fixture(t);
    await mkdir(join(cwd, 'config'));
    await writeFile(join(cwd, 'rules.txt'), 'original rules');
    await writeFile(join(cwd, 'config', 'firebase.json'), '{"firestore":{"rules":"firebase.rules"}}');
    await writeFile(join(cwd, 'config', 'firebase.rules'), 'firebase rules');
    const path = join(cwd, 'config', `fireemu.${extension}`);
    const config = { schemaVersion: 1, profile: 'strict', firebaseJson: 'firebase.json', rules: { source: 'rules.txt' } };
    await writeFile(path, extension === 'json' ? JSON.stringify(config) : 'schemaVersion = 1\nprofile = "strict"\nfirebaseJson = "firebase.json"\n[rules]\nsource = "rules.txt"\n');
    const snapshot = await snapshotInputs({ cwd, config: path, binaryPath }, world);
    assert.equal(snapshot.config.profile, 'strict');
    assert.equal(await readFile(snapshot.config.rules.source, 'utf8'), 'original rules');
    const firebase = JSON.parse(await readFile(snapshot.config.firebaseJson, 'utf8'));
    assert.equal(await readFile(firebase.firestore.rules, 'utf8'), 'firebase rules');
    await writeFile(path, 'invalid replacement');
    await writeFile(join(cwd, 'rules.txt'), 'changed rules');
    for (const name of ['generation-1', 'generation-2']) {
      const generation = await prepareGeneration(snapshot, join(root, name));
      const copied = JSON.parse(await readFile(generation.configPath, 'utf8'));
      assert.equal(copied.schemaVersion, 1);
      assert.equal(await readFile(copied.rules.source, 'utf8'), 'original rules');
    }
  });
}

for (const [extension, text, reason] of [
  ['toml', 'schemaVersion = [', /./],
  ['toml', 'profile = "strict"', /schemaVersion/],
  ['toml', 'schemaVersion = 1\n[daemon]\nclockStart = 2026-01-01T00:00:00Z', /quoted string/],
  ['toml', 'schemaVersion = 1\nvalue = inf', /non-finite/],
  ['json', '{', /./],
]) {
  test(`config error identifies ${extension} path: ${text}`, { skip: extension === 'toml' && !binaryPath }, async t => {
    const { cwd, world } = await fixture(t);
    const path = join(cwd, `broken.${extension}`);
    await writeFile(path, text);
    await assert.rejects(snapshotInputs({ cwd, config: path, binaryPath }, world), error => {
      assert.ok(error.message.includes(path), error.message);
      assert.ok(error.message.includes(extension.toUpperCase()), error.message);
      assert.match(error.message, reason);
      return true;
    });
  });
}

test('firebase.json and in-memory canonical config remain supported', async t => {
  const { cwd, world, root } = await fixture(t);
  await writeFile(join(cwd, 'firebase.json'), '{"firestore":{"rules":"firestore.rules"}}');
  await writeFile(join(cwd, 'firestore.rules'), 'rules');
  const firebase = await snapshotInputs({ cwd, config: 'firebase.json' }, world);
  const document = JSON.parse(await readFile(firebase.config.firebaseJson, 'utf8'));
  assert.equal(await readFile(document.firestore.rules, 'utf8'), 'rules');
  const other = join(root, 'other');
  await mkdir(other);
  const input = { schemaVersion: 1, profile: 'strict' };
  const object = await snapshotInputs({ cwd, config: input }, other);
  assert.equal(object.config.profile, 'strict');
  assert.deepEqual(input, { schemaVersion: 1, profile: 'strict' });
});

test('TOML parser timeout retires its native child', { skip: process.platform === 'win32' }, async t => {
  const { root, cwd, world } = await fixture(t);
  const pidFile = join(root, 'parser.pid');
  const parser = join(root, 'slow-parser');
  await writeFile(parser, `#!${process.execPath}\nrequire('node:fs').writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);\n`, { mode: 0o700 });
  await writeFile(join(cwd, 'fireemu.toml'), 'schemaVersion = 1');
  await assert.rejects(snapshotInputs({ cwd, config: 'fireemu.toml', binaryPath: parser, snapshotTimeoutMs: 500 }, world), error => {
    assert.ok(error.message.includes('TOML'));
    assert.equal(error.cause.signal, 'SIGKILL');
    return true;
  });
  const pid = Number(await readFile(pidFile, 'utf8'));
  assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
});

test('snapshotInputs auto-discovers fireemu.toml/fireemu.json/firebase.json unless config: false, and links Python venv in copy mode (PICT matrix)', async t => {
  const { readlink, realpath } = await import('node:fs/promises');
  // PICT-generated 15 cases covering config_option x ambient_file x snapshot_mode x codebase_kind
  const cases = [
    ['omitted', 'fireemu_toml', 'copy', 'none'],
    ['omitted', 'firebase_json', 'copy', 'none'],
    ['omitted', 'none', 'copy', 'python_venv'],
    ['disabled_false', 'fireemu_toml', 'copy', 'none'],
    ['omitted', 'none', 'copy', 'none'],
    ['explicit_toml', 'none', 'copy', 'node'],
    ['explicit_object', 'fireemu_toml', 'in_place', 'node'],
    ['explicit_toml', 'fireemu_toml', 'symlink_deps', 'python_venv'],
    ['disabled_false', 'firebase_json', 'symlink_deps', 'node'],
    ['omitted', 'none', 'symlink_deps', 'node'],
    ['explicit_object', 'firebase_json', 'copy', 'python_venv'],
    ['explicit_object', 'none', 'symlink_deps', 'none'],
    ['disabled_false', 'none', 'in_place', 'python_venv'],
    ['omitted', 'firebase_json', 'in_place', 'none'],
    ['explicit_toml', 'firebase_json', 'in_place', 'none'],
  ];

  for (const [index, [configOption, ambientFile, snapshotMode, codebaseKind]] of cases.entries()) {
    const needsToml = (configOption === 'explicit_toml') || (configOption === 'omitted' && ambientFile === 'fireemu_toml');
    if (needsToml && !binaryPath) continue;

    const { cwd, world } = await fixture(t);
    await writeFile(join(cwd, 'firestore.rules'), 'rules_version = "2";');
    if (ambientFile === 'fireemu_toml') {
      await writeFile(join(cwd, 'fireemu.toml'), 'schemaVersion = 1\nprofile = "strict"\n[rules]\nsource = "firestore.rules"\n');
    } else if (ambientFile === 'firebase_json') {
      await writeFile(join(cwd, 'firebase.json'), JSON.stringify({ firestore: { rules: 'firestore.rules' } }));
    }

    let functionsSource;
    if (codebaseKind === 'node') {
      functionsSource = join(cwd, 'fn-node');
      await mkdir(join(functionsSource, 'node_modules', 'pkg'), { recursive: true });
      await writeFile(join(functionsSource, 'index.js'), 'export const ok = 1;');
      await writeFile(join(functionsSource, 'node_modules', 'pkg', 'index.js'), 'module.exports = 1;');
    } else if (codebaseKind === 'python_venv') {
      functionsSource = join(cwd, 'fn-py');
      await mkdir(join(functionsSource, 'venv', 'bin'), { recursive: true });
      await writeFile(join(functionsSource, 'requirements.txt'), 'firebase-functions\n');
      await writeFile(join(functionsSource, 'main.py'), 'def ok(): pass\n');
      await writeFile(join(functionsSource, 'venv', 'pyvenv.cfg'), 'home = /usr/bin\n');
      await writeFile(join(functionsSource, 'venv', 'bin', 'python'), '#!/bin/sh\n');
    }

    const normalizedSnapshotMode = snapshotMode.replace('_', '-');
    const opts = {
      cwd,
      binaryPath,
      functionsSnapshotMode: normalizedSnapshotMode,
      env: { NODE_PATH: '' },
      ...(functionsSource ? { functionsSource } : {}),
    };
    if (configOption === 'explicit_toml') {
      const explicitPath = join(cwd, 'explicit.toml');
      await writeFile(explicitPath, 'schemaVersion = 1\nprofile = "emulator"\n');
      opts.config = explicitPath;
    } else if (configOption === 'explicit_object') {
      opts.config = { schemaVersion: 1, profile: 'emulator' };
    } else if (configOption === 'disabled_false') {
      opts.config = false;
    }

    const snap = await snapshotInputs(opts, world);
    const tag = `case#${index} ${configOption}/${ambientFile}/${snapshotMode}/${codebaseKind}`;

    if (configOption === 'omitted' && ambientFile === 'fireemu_toml') {
      assert.equal(snap.config.profile, 'strict', tag);
      assert.ok(snap.config.rules?.source, tag);
    } else if (configOption === 'omitted' && ambientFile === 'firebase_json') {
      assert.ok(snap.config.firebaseJson, tag);
    } else if (configOption === 'disabled_false') {
      assert.equal(snap.config.firebaseJson, undefined, tag);
      assert.equal(snap.config.rules, undefined, tag);
    } else if (configOption === 'explicit_toml' || configOption === 'explicit_object') {
      assert.equal(snap.config.profile, 'emulator', tag);
    }

    if (codebaseKind === 'python_venv' && snapshotMode !== 'in_place') {
      assert.equal(
        await readlink(join(snap.config.functions.source, 'venv')),
        await realpath(join(functionsSource, 'venv')),
        `${tag}: Python venv must be symlinked even in copy mode`,
      );
    }
  }
});

test('the classified config keys follow the published schema', async () => {
  const schema = JSON.parse(await readFile(new URL('../../spec/config/fireemu.schema.json', import.meta.url), 'utf8'));
  const shared = Object.keys(configKeys.sharedSections);
  assert.deepEqual([...configKeys.fireemuSections, ...shared, '$schema', 'schemaVersion'].sort(), Object.keys(schema.properties).sort());
  for (const name of shared) {
    const { fireemu, likely = [], either = [] } = configKeys.sharedSections[name];
    // The deprecated `firestore.rules` is never read by the daemon and counts as the firebase.json key.
    const known = Object.keys(schema.properties[name].properties).filter(key => name !== 'firestore' || key !== 'rules');
    assert.deepEqual([...fireemu, ...likely, ...either].sort(), known.sort(), name);
  }
});

test('an inline fireemu config gets schemaVersion 1 without changing the caller object', () => {
  const inputs = [
    ...configKeys.fireemuSections.map(name => ({ [name]: {} })),
    ...Object.entries(configKeys.sharedSections).flatMap(([name, { fireemu, likely = [] }]) => [...fireemu, ...likely].map(key => ({ [name]: { [key]: 'value' } }))),
    { schemaVersion: undefined, profile: 'strict' },
    { firestore: { missingIndexes: 'report' }, storage: { rules: 'storage.rules' }, functions: { source: 'functions' } },
    { functions: { source: 'functions' }, firestore: { edition: 'enterprise' } },
  ];
  for (const input of inputs) {
    const before = structuredClone(input);
    const normalized = normalizeInlineConfig(input);
    assert.deepEqual(normalized, { ...before, schemaVersion: 1 });
    assert.notEqual(normalized, input);
    assert.deepEqual(input, before);
  }
});

test('versioned configs, paths, firebase.json content and undecided objects are passed on as they are', () => {
  const inputs = [
    'fireemu.toml',
    { schemaVersion: 1, firestore: { missingIndexes: 'report' } },
    // The daemon refuses an unknown version; it must not be replaced.
    { schemaVersion: 2, profile: 'strict' },
    { schemaVersion: null, profile: 'strict' },
    null,
    [{ profile: 'strict' }],
    { firestore: 'missingIndexes', database: 'x' },
    { firestore: { rules: 'firestore.rules', indexes: 'firestore.indexes.json' } },
    { firestore: { rules: 'firestore.rules', location: 'nam5', edition: 'standard' } },
    { firestore: [{ database: '(default)', rules: 'firestore.rules' }] },
    { functions: [{ source: 'one', codebase: 'one' }] },
    { functions: { source: 'functions', runtime: 'nodejs22' } },
    { hosting: { public: 'public' }, emulators: { auth: { port: 9099 } } },
    { database: { rules: 'database.rules.json' } },
    { auth: { providers: {} }, storage: { rules: 'storage.rules' }, functions: { source: 'functions' } },
    { firestore: null },
    { unknown: 1 },
    {},
  ];
  for (const input of inputs) assert.equal(normalizeInlineConfig(input), input, JSON.stringify(input));
});

test('an inline config that mixes both files names one key of each', () => {
  for (const [input, fireemu, firebase] of [
    // Reading this as a fireemu config would leave the Rules file unloaded.
    [{ firestore: { missingIndexes: 'report', rules: 'firestore.rules' } }, 'firestore.missingIndexes', 'firestore.rules'],
    [{ profile: 'strict', hosting: [{ public: 'public' }] }, 'profile', 'hosting'],
    ...['emulators', 'extensions', 'dataconnect', 'apphosting', 'remoteconfig'].map(name => [{ [name]: {}, daemon: {} }, 'daemon', name]),
    [{ profile: 'strict', auth: 'x', storage: 'y', functions: { runtime: 'nodejs22' } }, 'profile', 'functions.runtime'],
  ]) {
    assert.throws(() => normalizeInlineConfig(input), error => {
      assert.equal(error.name, 'TypeError');
      assert.ok(error.message.includes(`(${fireemu})`) && error.message.includes(`(${firebase})`), error.message);
      assert.match(error.message, /firebaseJson option/);
      return true;
    });
  }
});

test('snapshotInputs keeps the settings of an unversioned fireemu config, also beside firebaseJson', async t => {
  const { root, cwd, world } = await fixture(t);
  await writeFile(join(cwd, 'firebase.json'), '{"firestore":{"rules":"firestore.rules"}}');
  await writeFile(join(cwd, 'firestore.rules'), 'rules');
  const config = Object.freeze({ firestore: Object.freeze({ missingIndexes: 'report' }) });
  const inline = await snapshotInputs({ cwd, config }, world);
  assert.equal(inline.config.schemaVersion, 1);
  assert.equal(inline.config.firebaseJson, undefined);
  assert.deepEqual(inline.config.firestore, { missingIndexes: 'report' });
  assert.deepEqual(config, { firestore: { missingIndexes: 'report' } });
  const other = join(root, 'other');
  await mkdir(other);
  const beside = await snapshotInputs({ cwd, config, firebaseJson: 'firebase.json' }, other);
  assert.deepEqual(beside.config.firestore, { missingIndexes: 'report' });
  const firebase = JSON.parse(await readFile(beside.config.firebaseJson, 'utf8'));
  assert.equal(await readFile(firebase.firestore.rules, 'utf8'), 'rules');
});
