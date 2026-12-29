import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect } from 'node:http2';
import test from 'node:test';
import { withTestWorld } from '../fireemu/testing.mjs';
import { normalizeInlineConfig } from '../fireemu/testing-config.mjs';

const binaryPath = process.env.FIREEMU_TEST_BINARY;
const native = { skip: !binaryPath, timeout: 30000 };
const options = { binaryPath, projectId: 'demo-assertion', services: ['firestore'], config: false };
const root = '/v1/projects/demo-assertion/databases/(default)/documents';
const query = { structuredQuery: { from: [{ collectionId: 'items' }], orderBy: ['a','b'].map(fieldPath => ({ field: { fieldPath }, direction: 'ASCENDING' })) } };
const request = (host, path, method = 'GET', body) => fetch('http://' + host + path, {
  method, headers: { authorization: 'Bearer owner', 'content-type': 'application/json' }, body: JSON.stringify(body),
});

test('assertionPort alone identifies a fireemu configuration', () => {
  assert.deepEqual(normalizeInlineConfig({firestore:{assertionPort:false}}), {schemaVersion:1,firestore:{assertionPort:false}});
});

test('the assertion address is private, generation-aware and guarded against SDK overrides', native, async () => {
  await withTestWorld(options, async world => {
    const api = world.firestore;
    const main = world.environment.FIRESTORE_EMULATOR_HOST;
    const host = api.assertHost;
    const headers = api.assertHeaders;
    const token = headers?.['x-fireemu-assertion-token'];
    assert.match(token, /^[0-9a-f]{64}$/);
    assert.deepEqual(headers, {'x-fireemu-assertion-token':token});
    assert.ok(Object.isFrozen(headers));
    assert.notEqual(token, world.environment.FIREEMU_CONTROL_TOKEN);
    const read = async (address, auth) => (await fetch('http://'+address+root+':runQuery', {
      method:'POST', headers:{authorization:'Bearer owner','content-type':'application/json',...auth}, body:JSON.stringify(query),
    })).status;
    assert.equal(await read(main, headers), 200);
    assert.deepEqual((await api.missingIndexes()).missingIndexes, []);
    assert.match(host, /^127\.0\.0\.1:[1-9]\d*$/);
    assert.deepEqual(api.assertAddress, {host:'127.0.0.1', port:Number(host.split(':')[1])});
    assert.notEqual(main, host);
    assert.equal((await world.control('GET','/v1/capabilities')).firestoreAssertHost, host);
    const saved = process.env.FIRESTORE_EMULATOR_HOST;
    try {
      delete process.env.FIRESTORE_EMULATOR_HOST;
      assert.deepEqual(api.assertSettings(), {host, ssl:false});
      process.env.FIRESTORE_EMULATOR_HOST = host;
      assert.deepEqual(api.assertSettings(), {host, ssl:false});
      for (const value of [main, '']) {
        process.env.FIRESTORE_EMULATOR_HOST = value;
        assert.throws(() => api.assertSettings(), /FIRESTORE_EMULATOR_HOST.*assertHeaders.*customHeaders/);
      }
    } finally {
      if (saved === undefined) delete process.env.FIRESTORE_EMULATOR_HOST;
      else process.env.FIRESTORE_EMULATOR_HOST = saved;
    }
    const injected = {};
    const restore = world.injectEnv(injected);
    let browser;
    await world.wireBrowser({addInitScript(_, args) { browser = args.payload; }});
    const child = await world.run(process.execPath, ['-e','console.log(JSON.stringify(process.env))']);
    for (const target of [world.endpoints, world.environment, injected, browser, JSON.parse(child.stdout)]) {
      assert.ok(!JSON.stringify(target).includes(host));
      assert.ok(!JSON.stringify(target).includes(token));
      assert.ok(!JSON.stringify(target).includes('"port":'+api.assertAddress.port));
    }
    assert.equal(injected.FIRESTORE_EMULATOR_HOST, main);
    restore();
    const clone = await world.clone();
    const sibling = clone.firestore.assertHost;
    const cloneHeaders = clone.firestore.assertHeaders;
    const cloneMain = clone.environment.FIRESTORE_EMULATOR_HOST;
    assert.equal(await read(cloneMain, headers), 401);
    assert.equal(await read(main, cloneHeaders), 401);
    assert.equal(await read(cloneMain, cloneHeaders), 200);
    assert.match(sibling, /^127\.0\.0\.1:\d+$/);
    assert.notEqual(host, sibling);
    assert.ok((await request(main, root+'/items/a', 'PATCH', {fields:{}})).ok);
    assert.equal((await request(host, root+'/items/a')).status, 200);
    assert.equal((await request(sibling, root+'/items/a')).status, 404);
    await clone.resetState();
    assert.deepEqual(clone.firestore.assertHeaders, cloneHeaders);
    await clone.reset({mode:'restart'});
    assert.notDeepEqual(clone.firestore.assertHeaders, cloneHeaders);
    assert.equal(clone.firestore.assertHost, sibling);
    assert.equal(await read(cloneMain, cloneHeaders), 401);
    assert.equal(await read(cloneMain, clone.firestore.assertHeaders), 200);
    assert.equal(await read(main, headers), 200);
    assert.equal((await clone.control('GET','/v1/capabilities')).firestoreAssertHost, sibling);
    await clone.dispose();
    await world.reset({mode:'restart'});
    assert.equal(await read(world.environment.FIRESTORE_EMULATOR_HOST, headers), 401);
    assert.equal(await read(world.environment.FIRESTORE_EMULATOR_HOST, api.assertHeaders), 200);
    assert.equal((await request(api.assertHost, root+'/items/a')).status, 404);
    assert.equal(api.assertHost, '127.0.0.1:'+api.assertAddress.port);
    assert.equal((await world.control('GET','/v1/capabilities')).firestoreAssertHost, api.assertHost);
  });
});

test('clone restart with a missing or lost reply hides stale headers until a successful retry', native, async t => {
  await withTestWorld({...options, config:{firestore:{assertionPort:false}}}, async world => {
    const clone = await world.clone();
    assert.equal(clone.firestore.assertHost, null);
    const old = clone.firestore.assertHeaders;
    const original = globalThis.fetch;
    let attempts = 0;
    t.mock.method(globalThis, 'fetch', async (url, init) => {
      if (String(url).endsWith(':restore')) {
        assert.equal(JSON.parse(init.body).rotateAssertionToken, true);
        assert.equal(clone.firestore.assertHeaders, null);
        if (++attempts === 1) return Response.json({});
        if (attempts === 2) {
          const response = await original(url, init);
          assert.equal(response.status, 200);
          await response.arrayBuffer();
          throw Error('lost restore reply');
        }
      }
      return original(url, init);
    });
    await assert.rejects(clone.reset({mode:'restart'}), /did not return a Firestore assertion token/);
    assert.equal(clone.firestore.assertHeaders, null);
    await assert.rejects(clone.reset({mode:'restart'}), /lost restore reply/);
    assert.equal(clone.firestore.assertHeaders, null);
    await clone.reset({mode:'restart'});
    assert.equal(attempts, 3);
    const current = clone.firestore.assertHeaders;
    assert.ok(current);
    assert.notDeepEqual(current, old);
    const url = 'http://'+clone.environment.FIRESTORE_EMULATOR_HOST+root+'/items';
    const read = headers => fetch(url, {headers:{authorization:'Bearer owner',...headers}});
    assert.equal((await read(old)).status, 401);
    assert.equal((await read(current)).status, 200);
  });
});

test('port-only clone restart expires pending HTTP/2 reads without issuing a token', native, async () => {
  const config = { productionExact: true, firestore: { assertionPort: true } };
  await withTestWorld({...options, config}, async world => {
    const clone = await world.clone();
    const client = connect('http://' + clone.firestore.assertHost);
    try {
      const origin = 'http://localhost:3000';
      const open = headers => {
        const stream = client.request({':method':'POST', ':path':root+':runQuery',
          'content-type':'application/json', authorization:'Bearer owner', origin, ...headers});
        const reply = new Promise((resolve, reject) => {
          stream.on('response', resolve).on('error', reject);
          stream.resume();
        });
        return {stream, reply};
      };
      const pending = open();
      // The second response confirms that both sets of HEADERS reached the server.
      const invalid = open({'x-fireemu-assertion-token':'invalid'});
      invalid.stream.end();
      const rejected = await invalid.reply;
      await clone.reset({mode:'restart'});
      assert.equal(clone.firestore.assertHeaders, null);
      pending.stream.end(JSON.stringify(query));
      for (const headers of [await pending.reply, rejected]) {
        assert.equal(headers[':status'], 401);
        assert.equal(headers['content-type'], 'application/json');
        assert.equal(headers['access-control-allow-origin'], origin);
      }
      const fresh = open();
      fresh.stream.end(JSON.stringify(query));
      assert.equal((await fresh.reply)[':status'], 200);
    } finally { client.destroy(); }
  });
});

test('assertion listener selection respects profile, explicit settings and service selection', native, async () => {
  for (const [config, enabled] of [
    [{productionExact:true}, false], [{productionExact:true, firestore:{assertionPort:true}}, true],
    [{firestore:{assertionPort:false}}, false], [{profile:'emulator'}, false],
    [{profile:'emulator',firestore:{assertionPort:true}}, true],
  ]) {
    await withTestWorld({...options,config}, async ({firestore}) => {
      if (config.productionExact) assert.equal(firestore.assertHeaders, null);
      else assert.match(firestore.assertHeaders['x-fireemu-assertion-token'], /^[0-9a-f]{64}$/);
      if (enabled) assert.match(firestore.assertHost, /^127\.0\.0\.1:\d+$/);
      else {
        assert.equal(firestore.assertHost, null);
        assert.equal(firestore.assertAddress, null);
        assert.throws(() => firestore.assertSettings(), /disabled.*firestore\.assertionPort/);
      }
    });
  }
  await withTestWorld({...options,services:['auth']}, async world => { assert.equal(world.firestore.assertAddress, null); assert.equal(world.firestore.assertHeaders, null); });
});

test('the assertion listener skips missing indexes and rejects mutations and streaming writes', native, async () => {
  await withTestWorld(options, async world => {
    const host = world.firestore.assertHost;
    const main = world.environment.FIRESTORE_EMULATOR_HOST;
    assert.ok((await request(host, root+':runQuery', 'POST', query)).ok);
    assert.deepEqual((await world.firestore.missingIndexes()).missingIndexes, []);
    await Promise.all(Array.from({length:8}, async (_, i) => {
      const response = await request(i%2 ? host : main, root+':runQuery', 'POST', query);
      assert.equal(response.status, i%2 ? 200 : 400);
      if (!(i%2)) assert.match(await response.text(), /The query requires an index/);
    }));
    assert.equal((await world.firestore.missingIndexes()).missingIndexes.length, 1);
    for (const [method,path] of [['POST',root+':commit'],['DELETE','/emulator'+root],['GET',root.replace('/documents','/collectionGroups/items/indexes')],
      ['PUT','/emulator/v1/projects/demo-assertion:securityRules'],['POST','/google.firestore.v1.Firestore/Write/channel'],['GET','/']]) {
      const res = await request(host,path,method,method==='GET'?undefined:{});
      assert.equal(res.status,400,path);
      const message = await res.text();
      assert.match(message, /read-only/);
      if (path === root+':commit') assert.ok(message.includes('db.doc(ref.path)'));
    }
    const client = connect('http://'+host);
    try {
      const call = async (rpc, message = Buffer.alloc(0)) => {
        const stream = client.request({':method':'POST',':path':'/google.firestore.'+rpc,'content-type':'application/grpc',te:'trailers'});
        return new Promise((resolve,reject) => {
          stream.on('trailers',resolve).on('error',reject);
          stream.resume();
          const header = Buffer.alloc(5);
          header.writeUInt32BE(message.length, 1);
          stream.end(Buffer.concat([header, message]));
        });
      };
      const name = Buffer.from(root.slice(4)+'/items/missing');
      const get = Buffer.concat([Buffer.from([10,name.length]),name]);
      const responses = await Promise.all([call('v1.Firestore/GetDocument',get),
        call('v1.Firestore/GetDocument',Buffer.concat([get,Buffer.from([26,0])]))]);
      assert.deepEqual(responses.map(headers => headers['grpc-status']), ['7','9']);
      const write = Buffer.from([26,0]);
      const direct = await call('v1.Firestore/Write', write);
      assert.equal(direct['grpc-status'],'9');
      assert.match(decodeURIComponent(direct['grpc-message']), /db\.doc\(ref\.path\)/);
      const stream = client.request({':method':'POST',':path':'/google.firestore.v1.Firestore/Write','content-type':'application/grpc',te:'trailers'});
      const trailers = new Promise((resolve,reject) => stream.on('trailers',resolve).on('error',reject));
      const response = [];
      stream.on('data', chunk => {
        response.push(chunk);
        if (Buffer.concat(response).length === 22) stream.end(Buffer.from([0,0,0,0,2,26,0]));
      });
      stream.write(Buffer.from([0,0,0,0,0]));
      const denied = await trailers;
      assert.deepEqual(Buffer.concat(response), Buffer.concat([Buffer.from([0,0,0,0,17,10,12]),Buffer.from('assertion-ro'),Buffer.from([18,1,10])]));
      assert.equal(denied['grpc-status'],'9');
      assert.match(decodeURIComponent(denied['grpc-message']), /db\.doc\(ref\.path\)/);
      for (const rpc of ['v1.Firestore/Commit','admin.v1.FirestoreAdmin/ListIndexes']) {
        const headers = await call(rpc);
        assert.equal(headers['grpc-status'],'9');
        assert.match(decodeURIComponent(headers['grpc-message']), /read-only/);
      }
    } finally { client.destroy(); }
  });
});

test('standalone exec publishes the opt-in assertion host only in the ready descriptor', native, async t => {
  const cwd = await mkdtemp(join(tmpdir(),'fireemu-assert-cli-'));
  t.after(() => rm(cwd,{recursive:true,force:true}));
  const config = join(cwd,'fireemu.toml');
  const ready = join(cwd,'ready.json');
  // Neither valueless flag may consume the other flag or the config path in the first CLI pass.
  await writeFile(config,'schemaVersion=1\nfirestore.assertionPort=1\n');
  const invalid = spawnSync(binaryPath, ['up','--no-config-discovery','--firestore-assertion-port','--owner-stdin',
    '--config',config,'--only','firestore','--firestore-port','0','--http-port','0','--hub-port','0','--logging-port','0'],
    {cwd, encoding:'utf8', input:''});
  assert.notEqual(invalid.status, 0);
  assert.match(invalid.stderr, /firestore\.assertionPort must be a boolean/);
  let refusal;
  for (const [setting, flag, enabled] of [['',false,false],['false',true,true],['true',false,true]]) {
    await writeFile(config,'schemaVersion=1\nprofile="strict"\nproductionExact=true\nnetwork.allowNonLoopbackHosts=true\n'+(setting?'firestore.assertionPort='+setting+'\n':''));
    const script = `
      const assert = require('node:assert/strict');
      const ready = JSON.parse(require('node:fs').readFileSync(process.argv[1]));
      assert.equal(ready.assertionToken, undefined);
      assert.equal(Boolean(ready.firestoreAssertHost), process.argv[2]==='true');
      assert.equal(ready.environment.FIRESTORE_EMULATOR_HOST, process.env.FIRESTORE_EMULATOR_HOST);
      if (ready.firestoreAssertHost) {
        assert.match(ready.firestoreAssertHost, /^127[.]0[.]0[.]1:[0-9]+$/);
        assert.ok(!Object.values(process.env).includes(ready.firestoreAssertHost));
      }
      (async () => {
        for (let attempt = 0; attempt < 2; ++attempt) {
          const response = await fetch('http://'+process.env.FIRESTORE_EMULATOR_HOST+process.argv[3], {
            method:'POST', headers:{authorization:'Bearer owner','content-type':'application/json'}, body:process.argv[4]
          });
          assert.equal(response.status,400);
          const text = await response.text();
          assert.match(text, /The query requires an index/);
          if (!attempt) console.log('REFUSAL '+JSON.stringify(text));
        }
      })().catch(error => { console.error(error); process.exitCode = 1; });
    `;
    const result = spawnSync(binaryPath, ['exec',...(flag?['--firestore-assertion-port']:[]),'--config',config,
      '--only','firestore','--project',options.projectId,'--ready-file',ready,'--firestore-port','0','--http-port','0',
      '--hub-port','0','--logging-port','0','--',process.execPath,'-e',script,ready,String(enabled),root+':runQuery',JSON.stringify(query)], {cwd, encoding:'utf8'});
    assert.equal(result.status, 0, result.stderr);
    const body = result.stdout.split('\n').find(line => line.startsWith('REFUSAL '));
    assert.ok(body);
    refusal ??= body;
    assert.equal(body, refusal);
    assert.equal(result.stderr.match(/note: FAILED_PRECONDITION: missing Firestore index/g)?.length, 1);
    assert.match(result.stderr, /--write-missing-indexes/);
    assert.match(result.stderr, /--firestore-assertion-port --firestore-assertion-env/);
    assert.equal(result.stderr.includes('world.firestore.assertAddress'), enabled);
  }
});

test('assertion environment requires a standalone exec command', native, () => {
  for (const args of [['up'], ['emulators:start'], ['exec','--attach']]) {
    const result = spawnSync(binaryPath, [...args, '--firestore-assertion-env',
      ...(args[0] === 'exec' ? ['--',process.execPath,'-e',''] : [])], {encoding:'utf8', timeout:5000});
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, args[0] === 'exec' ? /--attach does not accept --firestore-assertion-env/ : /--firestore-assertion-env.*exec, not up/);
  }
});

test('exec exports only opted-in assertion values from this daemon', native, async t => {
  const cwd = await mkdtemp(join(tmpdir(),'fireemu-assert-env-'));
  t.after(() => rm(cwd,{recursive:true,force:true}));
  const table = await readFile(new URL('../../engine/verification/pict/exec_assertion_env.tsv', import.meta.url), 'utf8');
  for (const row of table.trim().split('\n').slice(1)) {
    const [optIn, port, exact] = row.split('\t').map(Number);
    await writeFile(join(cwd,'fireemu.toml'), 'schemaVersion=1\nproductionExact='+Boolean(exact)+'\n');
    const script = `
      const assert = require('node:assert/strict');
      const ready = JSON.parse(require('node:fs').readFileSync('ready.json'));
      assert.equal(Boolean(ready.firestoreAssertHost), ${Boolean(port)});
      assert.equal(Boolean(ready.assertionToken), ${!exact});
      assert.equal(process.env.FIREEMU_FIRESTORE_ASSERT_HOST, ${optIn} ? ready.firestoreAssertHost : undefined);
      assert.ok(process.env.FIREEMU_FIRESTORE_ASSERT_TOKEN === (${optIn} ? ready.assertionToken : undefined));
    `;
    const result = spawnSync(binaryPath, ['exec', ...(port ? ['--firestore-assertion-port'] : []),
      ...(optIn ? ['--firestore-assertion-env'] : []), '--config','fireemu.toml','--ready-file','ready.json',
      '--only','firestore','--project',options.projectId,'--firestore-port','0','--http-port','0','--hub-port','0',
      '--logging-port','0','--',process.execPath,'-e',script], {cwd, encoding:'utf8',
      env:{...process.env, FIREEMU_FIRESTORE_ASSERT_HOST:'stale', FIREEMU_FIRESTORE_ASSERT_TOKEN:'stale'}});
    assert.equal(result.status, 0, row+' '+result.stderr);
  }
});

test('exec --attach clears inherited assertion values', native, async t => {
  const cwd = await mkdtemp(join(tmpdir(),'fireemu-attach-'));
  t.after(() => rm(cwd,{recursive:true,force:true}));
  const project = 'demo-attach-' + process.pid;
  const script = `
    const assert = require('node:assert/strict');
    assert.ok(process.env.FIRESTORE_EMULATOR_HOST);
    assert.equal(process.env.FIREEMU_FIRESTORE_ASSERT_HOST, undefined);
    assert.equal(process.env.FIREEMU_FIRESTORE_ASSERT_TOKEN, undefined);
  `;
  const result = spawnSync(binaryPath, ['exec','--only','firestore','--project',project,
    '--firestore-port','0','--http-port','0','--hub-port','auto','--logging-port','0',
    '--',process.execPath,'-e',`
      const child = require('node:child_process').spawnSync(process.argv[1],
        ['exec','--attach','--project',process.argv[2],'--',process.execPath,'-e',process.argv[3]],
        {stdio:'inherit', env:{...process.env, FIREEMU_FIRESTORE_ASSERT_HOST:'stale', FIREEMU_FIRESTORE_ASSERT_TOKEN:'stale'}});
      process.exitCode = child.status ?? 1;
    `,binaryPath,project,script], {cwd, encoding:'utf8', timeout:25000});
  assert.equal(result.status, 0, result.stderr);
});
