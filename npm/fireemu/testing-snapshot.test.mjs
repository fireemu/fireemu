// The world tests start the engine that FIREEMU_BINARY_PATH names, or the one built in engine/build.
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {mkdir,mkdtemp,readFile,realpath,rm,symlink,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {snapshotInputs} from './testing-snapshot.mjs';

const root=fileURLToPath(new URL('../../',import.meta.url));
const binary=process.env.FIREEMU_BINARY_PATH??join(root,'engine/build/femu_cli');

async function project(t,firebase,directories=['functions']){
  const dir=await realpath(await mkdtemp(join(tmpdir(),'fireemu-snapshot-')));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  await writeFile(join(dir,'firebase.json'),JSON.stringify(firebase));
  for(const name of directories){
    await mkdir(join(dir,name),{recursive:true});
    await writeFile(join(dir,name,'package.json'),'{"main":"index.js"}');
    await writeFile(join(dir,name,'index.js'),`const probe=(req,res)=>res.end(${JSON.stringify(name)});probe.__femuTrigger={generation:2,trigger:{type:'http'}};exports.probe=probe;`);
  }
  return dir;
}

async function snapshot(t,cwd,options={}){
  const work=await realpath(await mkdtemp(join(tmpdir(),'fireemu-world-')));
  t.after(()=>rm(work,{recursive:true,force:true}));
  await snapshotInputs({cwd,env:{},services:['functions'],...options},work);
  const config=JSON.parse(await readFile(join(work,'baseline','fireemu.json'),'utf8'));
  return JSON.parse(await readFile(config.firebaseJson,'utf8'));
}

for(const [label,options] of [['discovered',{}],['named by firebaseJson',{firebaseJson:'firebase.json'}],['named by config',{config:'firebase.json'}]]){
  test(`a Functions declaration without a source takes the functions directory: ${label}`,async t=>{
    const dir=await project(t,{functions:{}});
    const {functions}=await snapshot(t,dir,options);
    assert.notEqual(functions.source,join(dir,'functions'));
    assert.match(await readFile(join(functions.source,'index.js'),'utf8'),/"functions"/);
  });
}

test('each codebase keeps its own source and only an absent one is replaced',async t=>{
  const dir=await project(t,{functions:[{codebase:'default'},{codebase:'second',source:'other'}]},['functions','other']);
  const {functions}=await snapshot(t,dir);
  assert.match(await readFile(join(functions[0].source,'index.js'),'utf8'),/"functions"/);
  assert.match(await readFile(join(functions[1].source,'index.js'),'utf8'),/"other"/);
});

test('an invalid source is left for the daemon to refuse',async t=>{
  const dir=await project(t,{functions:{source:''}});
  assert.equal((await snapshot(t,dir)).functions.source,'');
});

test('Functions are not copied when the world does not start them',async t=>{
  const dir=await project(t,{functions:{},firestore:{}},[]);
  assert.equal((await snapshot(t,dir,{services:['firestore']})).functions,undefined);
});

test('createTestWorld serves the functions of `"functions": {}`',{timeout:60000,skip:existsSync(binary)?false:`no engine at ${binary}`},async t=>{
  process.env.FIREEMU_BINARY_PATH=binary;
  const {createTestWorld}=await import('./testing.mjs');
  const dir=await project(t,{functions:{}});
  const world=await createTestWorld({cwd:dir,services:['functions'],projectId:'demo-snapshot',
    env:{PATH:process.env.PATH,HOME:process.env.HOME,FIREEMU_RUNNER_NODE:join(root,'engine/tools/runner-node/femu_runner.mjs')}});
  try{
    const reply=await fetch(`http://${world.environment.FIREEMU_FUNCTIONS_HOST}/demo-snapshot/us-central1/probe`);
    assert.equal(reply.status,200);
    assert.equal(await reply.text(),'functions');
  }finally{
    await world.dispose();
  }
});

test('implicit database and hosting copy their inputs into the world',async t=>{
  const dir=await project(t,{
    emulators:{database:{},hosting:{}},
    database:{rules:'rules.json'},hosting:{public:'public'},
  },['public']);
  await writeFile(join(dir,'rules.json'),'{}');
  for(const options of [{firebaseJson:'firebase.json'},{config:'firebase.json'}]){
    const config=await snapshot(t,dir,{...options,services:undefined});
    assert.notEqual(config.database.rules,join(dir,'rules.json'));
    assert.notEqual(config.hosting.public,join(dir,'public'));
    assert.equal(await readFile(config.database.rules,'utf8'),'{}');
    assert.match(await readFile(join(config.hosting.public,'index.js'),'utf8'),/"public"/);
  }
});

test('explicit services keep snapshot selection and JSON validation',async t=>{
  const dir=await project(t,{database:{rules:'rules.json'}},[]);
  await writeFile(join(dir,'rules.json'),'{}');
  const options={firebaseJson:'firebase.json',services:['database']};
  const config=await snapshot(t,dir,options);
  assert.equal(await readFile(config.database.rules,'utf8'),'{}');
  await writeFile(join(dir,'firebase.json'),'{');
  await assert.rejects(snapshot(t,dir,options),SyntaxError);
});

test('explicit firebaseJson starts declared services alongside configured Functions',{timeout:60000,skip:existsSync(binary)?false:`no engine at ${binary}`},async t=>{
  const {createTestWorld}=await import('./testing.mjs');
  const dir=await project(t,{
    functions:{},hosting:{public:'public'},
    emulators:{pubsub:{},database:{},hosting:{}},
  },['functions','public']);
  const world=await createTestWorld({binaryPath:binary,cwd:dir,firebaseJson:'firebase.json',projectId:'demo-snapshot',
    env:{PATH:process.env.PATH,HOME:process.env.HOME,FIREEMU_RUNNER_NODE:join(root,'engine/tools/runner-node/femu_runner.mjs')}});
  try{
    for(const name of ['functions','pubsub','database','hosting'])assert.ok(world.endpoints[name],name);
  }finally{
    await world.dispose();
  }
});

test('Hosting keeps the local SDK version alongside compat scripts',async t=>{
  const cwd=await project(t,{hosting:{public:'public'}},['public','node_modules/firebase']);
  const sdk=join(cwd,'node_modules/firebase');
  await writeFile(join(sdk,'package.json'),'{"version":"11.0.0"}');
  await writeFile(join(sdk,'firebase-app-compat.js'),'sdk');
  const work=await mkdtemp(join(tmpdir(),'fireemu-hosting-'));
  t.after(()=>rm(work,{recursive:true,force:true}));
  const {baseline}=await snapshotInputs({cwd,env:{},services:['hosting']},work);
  assert.equal(await readFile(join(baseline,'node_modules/firebase/package.json'),'utf8'),'{"version":"11.0.0"}');
});

test('remoteconfig.template copies relative regular files and leaves symlinks or parent traversal for the daemon',async t=>{
  const cwd=await project(t,{remoteconfig:{template:'rc/template.json'}},[]);
  await mkdir(join(cwd,'rc'),{recursive:true});
  const body='{"parameters":{"welcome":{"defaultValue":{"value":"Hello"}}}}';
  await writeFile(join(cwd,'rc','template.json'),body);
  const work=await realpath(await mkdtemp(join(tmpdir(),'fireemu-rc-')));
  t.after(()=>rm(work,{recursive:true,force:true}));
  const {baseline}=await snapshotInputs({cwd,env:{},services:['auth']},work);
  const snapped=JSON.parse(await readFile(join(baseline,'firebase.json'),'utf8'));
  assert.match(snapped.remoteconfig.template,/^remoteconfig-\d+\.json$/);
  assert.equal(await readFile(join(baseline,snapped.remoteconfig.template),'utf8'),body);

  const linkDir=await project(t,{remoteconfig:{template:'link.json'}},[]);
  await writeFile(join(linkDir,'target.json'),body);
  await symlink(join(linkDir,'target.json'),join(linkDir,'link.json'));
  const linkSnapped=await snapshot(t,linkDir,{services:['auth']});
  assert.equal(linkSnapped.remoteconfig.template,'link.json');

  for(const bad of ['template.json/','a:b.json']){
    const badDir=await project(t,{remoteconfig:{template:bad}},[]);
    await writeFile(join(badDir,'template.json'),body);
    if(process.platform!=='win32'&&bad==='a:b.json')await writeFile(join(badDir,bad),body);
    const badSnapped=await snapshot(t,badDir,{services:['auth']});
    assert.equal(badSnapped.remoteconfig.template,bad);
  }
});

test('createTestWorld loads remoteconfig.template as version 1 and restores it on reset',{timeout:60000,skip:existsSync(binary)?false:`no engine at ${binary}`},async t=>{
  const {createTestWorld}=await import('./testing.mjs');
  const dir=await project(t,{remoteconfig:{template:'remoteconfig.template.json'}},[]);
  await writeFile(join(dir,'remoteconfig.template.json'),'{"parameters":{"welcome":{"defaultValue":{"value":"Hello"}}}}');
  const world=await createTestWorld({binaryPath:binary,cwd:dir,services:['auth'],projectId:'demo-rc-snapshot',
    env:{PATH:process.env.PATH,HOME:process.env.HOME}});
  try{
    const templateUrl=new URL(`projects/${world.projectId}/remoteConfig`,world.endpoints.control.apiBaseUrl);
    const headers={authorization:`Bearer ${world.environment.FIREEMU_CONTROL_TOKEN}`};
    const initial=await fetch(templateUrl,{headers});
    assert.equal(initial.status,200);
    const initialBody=await initial.json();
    assert.equal(initialBody.parameters.welcome.defaultValue.value,'Hello');
    assert.equal(initialBody.version.versionNumber,'1');

    const publish=await fetch(templateUrl,{method:'PUT',headers:{...headers,'content-type':'application/json','if-match':'*'},
      body:JSON.stringify({parameters:{welcome:{defaultValue:{value:'Updated'}}}})});
    assert.equal(publish.status,200);
    await world.reset();
    const afterReset=await fetch(new URL(`projects/${world.projectId}/remoteConfig`,world.endpoints.control.apiBaseUrl),
      {headers:{authorization:`Bearer ${world.environment.FIREEMU_CONTROL_TOKEN}`}});
    assert.equal(afterReset.status,200);
    const resetBody=await afterReset.json();
    assert.equal(resetBody.parameters.welcome.defaultValue.value,'Hello');
    assert.equal(resetBody.version.versionNumber,'1');
  }finally{
    await world.dispose();
  }
});
