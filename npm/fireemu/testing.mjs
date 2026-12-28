// A test world owns a daemon, private input snapshots and generation-scoped clients.
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { resolveBinary, ensureExecutable } from './binary.mjs';
import { functionsSelected, snapshotInputs, prepareGeneration, removeSnapshotTree } from './testing-snapshot.mjs';
import { createWorldQueue, waitRequestTimeoutMs } from './testing-queue.mjs';
import { createControlClient } from './control.mjs';
import { advanceBody, toBody } from './testing-clock.mjs';
import { formatSnapshotBytes, warnFunctionsCopy } from './testing-copy-warning.mjs';
import { createFaults } from './testing-faults.mjs';

const endpointVariables = {firestore:'FIRESTORE_EMULATOR_HOST',auth:'FIREBASE_AUTH_EMULATOR_HOST',storage:'FIREBASE_STORAGE_EMULATOR_HOST',functions:'FIREEMU_FUNCTIONS_HOST',hosting:'FIREEMU_HOSTING_HOST',eventarc:'CLOUD_EVENTARC_EMULATOR_HOST',tasks:'CLOUD_TASKS_EMULATOR_HOST',pubsub:'PUBSUB_EMULATOR_HOST',database:'FIREBASE_DATABASE_EMULATOR_HOST',appcheck:'FIREEMU_APP_CHECK_EMULATOR_HOST',hub:'FIREBASE_EMULATOR_HUB',logging:'FIREBASE_LOGGING_EMULATOR_HOST'};
const emulatorVariables = new Set([...Object.values(endpointVariables),'FIREBASE_CONFIG','NODE_PATH','FIREBASE_FIRESTORE_EMULATOR_ADDRESS','STORAGE_EMULATOR_HOST','FIREEMU_CONTROL_TOKEN','FIREEMU_CONTROL_URL','FIREEMU_APP_CHECK_EMULATOR_HOST','FIREEMU_AUTH_JWKS_URL','FIREEMU_APP_CHECK_JWKS_URL','FIREEMU_APP_CHECK_DEBUG_TOKEN_URL','FIREBASE_DATABASE_EMULATOR_HOST']);
const emptyEnvironment=base=>Object.fromEntries(Object.entries(base).filter(([name])=>!emulatorVariables.has(name)));
const nonInjectableEnv=new Set(['TMPDIR','TEMP','TMP']);
const globalEnvInjectionStacks=new WeakMap();
const applyEnvInjection=(target,env)=>{
  for(const key of emulatorVariables){
    if(!nonInjectableEnv.has(key)&&!Object.prototype.hasOwnProperty.call(env,key))delete target[key];
  }
  for(const [key,value] of Object.entries(env)){
    if(nonInjectableEnv.has(key))continue;
    if(value===undefined)delete target[key];
    else target[key]=value;
  }
};

function supervise(command,args,options){
  const child=spawn(command,args,{...options,stdio:options.stdio??['ignore','pipe','pipe'],windowsHide:true,detached:process.platform!=='win32'});
  let output='',errorOutput='',result,commandResult;
  if(options.commandOwner)child.on('message',message=>{if(message?.type==='command-exit')commandResult=message;});
  child.stdin?.on('error',()=>{});
  child.stdout?.on('data',data=>{output=(output+data).slice(-65536);});
  let pending='';
  const forward=line=>{
    if(/^(warning|note):/.test(line))process.stderr.write(line+'\n');
  };
  child.stderr?.setEncoding('utf8').on('data',data=>{
    errorOutput=(errorOutput+data).slice(-65536);
    if(options.commandOwner)return;
    const lines=(pending+data).split('\n');
    pending=lines.pop().slice(0,65536);
    for(const line of lines)forward(line);
  }).on('end',()=>forward(pending));
  const exited=new Promise(resolve=>{
    child.once('error',error=>{result={error};resolve(result);});
    child.once('close',(code,signal)=>{result??=commandResult?.error?{error:Error(commandResult.error)}:commandResult??{code,signal};resolve(result);});
  });
  return {child,exited,commandOwner:options.commandOwner,result:()=>result,output:()=>output,errorOutput:()=>errorOutput};
}
// macOS answers EPERM to a process-group signal while the group's members are exiting. The wait
// below still requires the tree to close, so EPERM is treated like ESRCH.
async function stop(process,timeout=5000){
  if(!process||process.result())return;
  const signal=kind=>{if(process.result())return;try{if(globalThis.process.platform==='win32')process.child.kill(kind);else globalThis.process.kill(-process.child.pid,kind);}catch(error){if(error.code!=='ESRCH'&&error.code!=='EPERM')throw error;}};
  process.child.stdin?.end();
  // Windows SIGTERM kills the owner before it can handle EOF and run taskkill.
  if(globalThis.process.platform!=='win32'||!process.commandOwner)signal('SIGTERM');
  let timer;
  const grace=new Promise(resolve=>{timer=setTimeout(()=>resolve(false),timeout);});
  const retired=await Promise.race([process.exited.then(()=>true),grace]);
  clearTimeout(timer);
  if(!retired){
    signal('SIGKILL');
    const forced=new Promise(resolve=>{timer=setTimeout(()=>resolve(false),5000);});
    const closed=await Promise.race([process.exited.then(()=>true),forced]);
    clearTimeout(timer);
    if(!closed)throw Error('test world process tree did not close after forced retirement');
  }
}
function endpoints(descriptor,control){
  const result={};
  const decode=value=>{const url=new URL(value.includes('://')?value:`http://${value}`);return Object.freeze({host:url.hostname,port:Number(url.port),url:`${url.protocol}//${url.host}`});};
  result.control=Object.freeze({...decode(descriptor.controlUrl),origin:control.origin,apiBaseUrl:control.apiBaseUrl});
  for(const [service,name] of Object.entries(endpointVariables))if(descriptor.environment[name])result[service]=decode(descriptor.environment[name]);
  if(descriptor.hostingUrl)result.hosting=decode(descriptor.hostingUrl);
  return Object.freeze(result);
}

function snapshotBudget(options,timeout){
  const controller=new AbortController();
  const deadline=Date.now()+timeout;
  const timedOut=()=>{
    const error=Error('test world snapshot timed out');
    error.name='TimeoutError';
    return error;
  };
  const relay=()=>{if(!controller.signal.aborted)controller.abort(options.signal.reason);};
  const timer=setTimeout(()=>{if(!controller.signal.aborted)controller.abort(timedOut());},timeout);
  options.signal?.addEventListener('abort',relay,{once:true});
  if(options.signal?.aborted)relay();
  return {
    signal:controller.signal,
    check(){if(Date.now()>=deadline&&!controller.signal.aborted)controller.abort(timedOut());controller.signal.throwIfAborted();},
    close(){clearTimeout(timer);options.signal?.removeEventListener('abort',relay);},
  };
}

function largestCopiedTree(trees){
  if(!Array.isArray(trees)||!trees.length)return undefined;
  let largest=trees[0];
  for(const tree of trees){
    if(tree.bytes>largest.bytes||(tree.bytes===largest.bytes&&tree.files>largest.files))largest=tree;
  }
  return largest.files>0||largest.bytes>0?largest:undefined;
}

function formatTimeoutDiagnostic(progress){
  if(!progress)return 'test world snapshot timed out';
  const elapsedMs=Math.max(0,Math.round(Date.now()-progress.startedAt));
  const phase=progress.phase??'snapshot';
  const current=progress.current;
  const parts=[];
  if(progress.generation!==undefined){
    if(progress.initial){
      const init=progress.initial;
      const largest=largestCopiedTree(init.trees);
      const largestPart=largest?`; largest tree: ${largest.kind} ${JSON.stringify(largest.source)} (${largest.files} files, ${formatSnapshotBytes(largest.bytes)})`:'';
      parts.push(`initial input snapshot took ${init.elapsedMs} ms (${init.files} files, ${formatSnapshotBytes(init.bytes)}${largestPart})`);
    }
    if(current)parts.push(`generation ${progress.generation} copied ${current.files} files (${formatSnapshotBytes(current.bytes)}) so far`);
  }else{
    if(current)parts.push(`copied ${current.files} files (${formatSnapshotBytes(current.bytes)}) so far`);
    if(progress.activeTree){
      const t=progress.activeTree;
      parts.push(`active tree: ${t.kind} ${JSON.stringify(t.source)} (${t.files} files, ${formatSnapshotBytes(t.bytes)})`);
    }else{
      const largest=largestCopiedTree(progress.trees);
      if(largest)parts.push(`largest tree: ${largest.kind} ${JSON.stringify(largest.source)} (${largest.files} files, ${formatSnapshotBytes(largest.bytes)})`);
    }
  }
  const primaryTree=progress.activeTree??largestCopiedTree(progress.initial?.trees??progress.trees);
  const suggestSymlinkDeps=progress.functionsSnapshotMode==='copy'&&progress.withFunctions!==false&&Boolean(primaryTree?.symlinkable);
  const hint=suggestSymlinkDeps
    ?'Pass functionsSnapshotMode: "symlink-deps" to avoid duplicating dependency trees, or raise snapshotTimeoutMs.'
    :'Narrow unused inputs or raise snapshotTimeoutMs.';
  const detail=parts.length?`: ${parts.join('; ')}`:'';
  return `test world snapshot timed out during ${phase} after ${elapsedMs} ms (snapshotTimeoutMs: ${progress.timeoutMs})${detail}. ${hint}`;
}

function snapshotFailure(error,signal,progress){
  if(!signal.aborted)return error;
  const reason=signal.reason;
  if(reason?.name==='TimeoutError')return Error(formatTimeoutDiagnostic(progress),{cause:reason});
  return Error(`test world snapshot aborted${reason?.message?`: ${reason.message}`:''}`,{cause:reason??error});
}

// FIREEMU_TEST_WORLD_STATS=1 prints each snapshot and generation copy cost to stderr.
function logSnapshotStats(label,stats){
  if(process.env.FIREEMU_TEST_WORLD_STATS!=='1')return;
  process.stderr.write(`fireemu test world ${label}: ${stats.files} files, ${stats.bytes} bytes, ${stats.method}, ${stats.elapsedMs} ms\n`);
}

function retainCleanupError(error,cleanupError){
  if(error&&typeof error==='object')try{error.cleanupError=cleanupError;}catch{}
}

// AbortSignal.any needs Node 20.3; the package supports Node 20.
function anySignal(...signals){
  const controller=new AbortController();
  for(const signal of signals)signal.addEventListener('abort',()=>controller.abort(signal.reason),{once:true});
  return controller.signal;
}

const BASELINE_SNAPSHOT='__fireemu_baseline__';

// What the operations of one world share. A daemon world and a clone differ only in how they restart and release it.
const createCore=fields=>({services:undefined,config:undefined,current:undefined,generation:0,closing:false,disposed:false,queue:createWorldQueue(),clients:new Set(),clones:new Set(),snapshotLog:{initial:undefined,generations:[]},restart:undefined,release:undefined,...fields});
const check=core=>{if(core.closing||core.disposed)throw Error('test world is disposed');if(!core.current?.descriptor||core.current.process.result())throw Error('test world generation is unavailable');};
const stopClients=clients=>Promise.allSettled([...clients].map(async client=>{await stop(client);clients.delete(client);}));
const idleSignal=body=>AbortSignal.timeout(waitRequestTimeoutMs(body));
const requestFor=async(active,method,path,body,signal)=>{
  try{return await active.control.request(method,path,body,{signal});}
  catch(error){
    if(error.code==='FIREEMU_CONTROL_HTTP')error.message=`test world ${error.message}`;
    throw error;
  }
};
async function captureBaseline(active,timeout=5000){
  active.hasBaseline=false;
  active.baselineError=undefined;
  try{
    await requestFor(active,'POST','/v1/sessions/default/snapshots',{name:BASELINE_SNAPSHOT},AbortSignal.timeout(Math.min(5000,timeout)));
    active.hasBaseline=true;
  }catch(error){
    active.baselineError=error;
  }
}

// A clone is a world inside its parent's daemon: its own ports, clock, secrets and copy-on-write data, but no process.
// The parent's ordered lane admits it, so disposing or restarting the parent finds every clone made before.
const cloneWorld=(parent,cloneOptions)=>parent.queue.ordered(async()=>{
  check(parent);
  const source=parent.current;
  // A clone with Functions of its own is ready once its worker is, which may take as long as a start of the parent.
  const isolated=cloneOptions?.functions==='isolate';
  const descriptor=await requestFor(source,'POST','/v1/worlds',{...cloneOptions},isolated?AbortSignal.timeout(parent.options.startupTimeoutMs??60_000):undefined);
  const id=descriptor.id;
  const directory=join(source.directory,'clones',id);
  const core=createCore({id,directory,options:parent.options,services:isolated?parent.services:parent.services.filter(name=>!functionsSelected([name])),config:parent.config,generation:parent.generation});
  core.snapshotLog=parent.snapshotLog;
  let world;
  const stopCommands=async()=>{
    const failures=(await stopClients(core.clients)).filter(result=>result.status==='rejected').map(result=>result.reason);
    if(failures.length)throw new AggregateError(failures,'test world clone commands did not stop; cleanup can be retried');
  };
  // A lost restore response can leave the daemon one generation ahead. Retry rotation even without a cached token.
  const restartAssertion={rotate:Boolean(descriptor.assertionToken),port:Boolean(descriptor.firestoreAssertHost)};
  core.restart=restoreBaseline=>stopCommands().then(()=>{
    delete core.current.descriptor.assertionToken;
    return restoreBaseline(restartAssertion);
  });
  core.release=async()=>{
    await stopCommands();
    // A daemon that is stopping, or has stopped, takes its clones with it.
    if(parent.current===source&&!source.process.result())await requestFor(source,'DELETE',`/v1/worlds/${encodeURIComponent(id)}`);
    await removeSnapshotTree(directory);
    parent.clones.delete(world);
  };
  try{
    const temporary=join(directory,'tmp');
    await mkdir(temporary,{recursive:true,mode:0o700});
    const controlUrl=`http://${descriptor.endpoints.control}`;
    const control=createControlClient({origin:controlUrl,token:descriptor.controlToken,requestTimeoutMs:parent.options.requestTimeoutMs});
    const active={
      process:source.process,directory,descriptor:{...descriptor,controlUrl},control,
      endpoints:endpoints({controlUrl,environment:descriptor.environment},control),
      hostingSites:Object.freeze([]),
      environment:Object.freeze({...descriptor.environment,NODE_PATH:source.environment.NODE_PATH,TMPDIR:temporary,TEMP:temporary,TMP:temporary,FIREEMU_TEST_WORLD_ID:id,FIREEMU_TEST_WORLD_GENERATION:String(core.generation)}),
    };
    // Snapshots are not copied: this one makes resetState() return the clone to the state it was made with.
    await captureBaseline(active);
    core.current=active;
    world=assembleWorld(core);
    parent.clones.add(world);
    return world;
  }catch(error){
    try{await core.release();}catch(cleanupError){retainCleanupError(error,cleanupError);}
    throw error;
  }
});

/** Build the frozen public object over `core`; its `current` generation must be ready. */
function assembleWorld(core){
  const {options,directory,queue,clients}=core;
  let checkpointSeq=0;
  // awaitIdle blocks until work finishes, which can need a clock move issued after it: it must not hold the ordered lane.
  const waitsForIdle=(method,path)=>String(method).toUpperCase()==='POST'&&typeof path==='string'&&/:awaitIdle(?:\?.*)?$/.test(path);
  const control=(method,path,body)=>waitsForIdle(method,path)
    ?queue.waiting(async signal=>{check(core);return requestFor(core.current,method,path,body,anySignal(idleSignal(body),signal));})
    :queue.ordered(async()=>{check(core);return requestFor(core.current,method,path,body);});
  let lastCheckedFailures={deadLettered:0,tasksFailed:0};
  const failureDetail=async(active,signal)=>{
    for(const endpoint of ['invocations','history']){
      try{
        const data=await requestFor(active,'GET',`/v1/sessions/default/functions/${endpoint}`,undefined,anySignal(signal,AbortSignal.timeout(1000)));
        const rows=Array.isArray(data)?data:data?.invocations??data?.history;
        const row=rows?.findLast(entry=>entry.error||/^(failed|error|timeout|http\s+[45]\d\d\b)/i.test(entry.outcome??entry.status)||Number(entry.status)>=400)??data?.deadLetters?.at(-1);
        if(row)return ` (${row.function??row.functionName??'unknown'}: ${String(row.error?.message??row.error??(Number(row.status)>=400?row.status:row.outcome??row.status)).slice(0,240)})`;
      }catch{/* Diagnostics are optional on older daemons. */}
    }
    return '';
  };
  const awaitIdle=async(settings={})=>{
    const {scope='all',timeoutSeconds=30,failOnError=false}=settings;
    if(typeof failOnError!=='boolean')throw TypeError('failOnError must be a boolean');
    if(scope!=='all'&&scope!=='runnable')throw TypeError('scope must be all or runnable');
    if(typeof timeoutSeconds!=='number'||!Number.isFinite(timeoutSeconds)||timeoutSeconds<0||timeoutSeconds>600)throw TypeError('timeoutSeconds must be a number from 0 through 600');
    const body={scope,timeoutSeconds};
    const path='/v1/sessions/default:awaitIdle';
    if(!functionsSelected(core.services))return control('POST',path,body);
    return queue.waiting(async signal=>{
      check(core);
      const active=core.current;
      const idle=await requestFor(active,'POST',path,body,anySignal(idleSignal(body),signal));
      if(idle?.note==='no functions runtime is configured'||!active.endpoints?.functions)return idle;
      if(!failOnError&&idle?.status==null)return idle;
      const status=idle?.status??await requestFor(active,'GET','/v1/sessions/default/functions',undefined,signal);
      const previous=lastCheckedFailures;
      const known=status?.epoch!=null&&previous.epoch!=null;
      if(known&&status.epoch<previous.epoch)return idle;
      if(failOnError&&status?.restartPaused===true)throw Error('Functions runner unavailable during awaitIdle (restartPaused: true)');
      const newer=known&&status.epoch>previous.epoch;
      const before={...previous};
      if(newer)before.tasksFailed=0;
      const after=failureCounts(status);
      if(status?.deadLettered==null&&(idle?.status!=null||idle?.deadLettered==null))after.deadLettered=before.deadLettered;
      if(status?.tasks?.failedTotal==null)after.tasksFailed=before.tasksFailed;
      if(idle?.status==null)after.deadLettered=Math.max(after.deadLettered,Number(idle?.deadLettered??0));
      if((newer||status?.epoch==null)&&after.deadLettered<before.deadLettered)before.deadLettered=0;
      if(status?.epoch==null&&after.tasksFailed<before.tasksFailed)before.tasksFailed=0;
      lastCheckedFailures={
        deadLettered:Math.max(before.deadLettered,after.deadLettered),
        tasksFailed:Math.max(before.tasksFailed,after.tasksFailed),
        epoch:status?.epoch??previous.epoch,
      };
      if(failOnError){
        try{checkFailures(before,after,'awaitIdle');}
        catch(error){
          error.message+=await failureDetail(active,signal);
          throw error;
        }
      }
      return idle;
    });
  };
  const failureCounts=status=>({
    deadLettered:Number(status?.deadLettered??0),
    tasksFailed:Number(status?.tasks?.failedTotal??0),
  });
  const checkFailures=(beforeFailures,afterFailures,operation)=>{
    const newDeadLetters=afterFailures.deadLettered-beforeFailures.deadLettered;
    const newTaskFailures=afterFailures.tasksFailed-beforeFailures.tasksFailed;
    if(newDeadLetters>0||newTaskFailures>0){
      const parts=[];
      if(newDeadLetters>0)parts.push(`${newDeadLetters} dead-lettered event(s)`);
      if(newTaskFailures>0)parts.push(`${newTaskFailures} failed task(s)`);
      throw Error(`background function(s) failed during ${operation}: ${parts.join(', ')}`);
    }
  };
  const advanceAndSettle=async(duration,settings={})=>{
    // Due timers exist only where Functions runs with virtual timers; elsewhere the daemon refuses runDue.
    const {scope='runnable',timeoutSeconds=20,timeZone,allowBackwards,failOnFunctionError=false,runTimers=functionsSelected(core.services)&&core.config.functions?.clock?.timers==='virtual'}=settings;
    if(scope!=='all'&&scope!=='runnable')throw TypeError('scope must be all or runnable');
    if(typeof timeoutSeconds!=='number'||!Number.isFinite(timeoutSeconds)||timeoutSeconds<0||timeoutSeconds>600)throw TypeError('timeoutSeconds must be a number from 0 through 600');
    if(typeof runTimers!=='boolean')throw TypeError('runTimers must be a boolean');
    if(typeof failOnFunctionError!=='boolean')throw TypeError('failOnFunctionError must be a boolean');
    // The wait is admitted right behind the move, so it sees the move and never delays later clock calls.
    const moved=queue.ordered(async()=>{
      check(core);
      const active=core.current;
      let beforeFailures=null;
      if(failOnFunctionError&&functionsSelected(core.services)){
        const beforeStatus=await requestFor(active,'GET','/v1/sessions/default/functions');
        beforeFailures=failureCounts(beforeStatus);
      }
      const clock=await requestFor(active,'POST','/v1/sessions/default/clock:advance',advanceBody(duration,{timeZone,allowBackwards}));
      let timers;
      if(runTimers)for(let round=0;round<100;round++){
        timers=await requestFor(active,'POST','/v1/sessions/default/clock:runDue',{budget:1000});
        if(!timers?.codebases?.some(codebase=>codebase.timers?.due>0))break;
      }
      return {active,clock,timers,beforeFailures};
    });
    const settled=queue.waiting(async signal=>{
      const {active,clock,timers,beforeFailures}=await moved;
      const body={scope,timeoutSeconds};
      const idle=await requestFor(active,'POST','/v1/sessions/default:awaitIdle',body,anySignal(idleSignal(body),signal));
      if(failOnFunctionError&&beforeFailures){
        const afterFailures=idle?.status==null
          ?failureCounts(await requestFor(active,'GET','/v1/sessions/default/functions',undefined,signal))
          :failureCounts(idle.status);
        if(idle?.status==null)afterFailures.deadLettered=Math.max(afterFailures.deadLettered,Number(idle?.deadLettered??0));
        checkFailures(beforeFailures,afterFailures,'advanceAndSettle');
      }
      return {clock,timers,idle};
    });
    return settled;
  };
  const assertUserSnapshotName=name=>{
    const resolved=String(name??'');
    if(!resolved||resolved==='.'||resolved==='..'||resolved===BASELINE_SNAPSHOT)throw TypeError('snapshot/checkpoint name must be a non-empty non-reserved string');
    return resolved;
  };
  const restoreSnapshot=(name,{rotate=false,port=false}={})=>requestFor(
    core.current,'POST',`/v1/sessions/default/snapshots/${encodeURIComponent(name)}:restore`,{waitForFunctions:true,...(rotate||port?{rotateAssertionToken:true}:{})},
    AbortSignal.timeout(options.requestTimeoutMs??80_000),
  ).then(result=>{
    if(rotate){
      if(!result?.assertionToken)throw Error('Clone restart did not return a Firestore assertion token.');
      core.current.descriptor.assertionToken=result.assertionToken;
    }
    lastCheckedFailures=failureCounts();
  });
  const restoreBaseline=async(assertion)=>{
    if(!core.current.hasBaseline){
      throw Error(`test world cannot reset state: startup baseline snapshot was not captured${core.current.baselineError?.message?` (${core.current.baselineError.message})`:''}`,{cause:core.current.baselineError});
    }
    await restoreSnapshot(BASELINE_SNAPSHOT,assertion);
  };
  const resetState=()=>queue.exclusive(async()=>{
    check(core);
    await restoreBaseline();
    return world;
  },Error('test world call cancelled: the world state was reset'));
  const rebaseline=(opts={})=>queue.exclusive(async()=>{
    check(core);
    // Control API replaces an existing snapshot atomically only after capture succeeds, so a 409
    // or budget failure preserves the previous baseline intact.
    await requestFor(core.current,'POST','/v1/sessions/default/snapshots',checkpointBody(BASELINE_SNAPSHOT,opts));
    core.current.hasBaseline=true;
    core.current.baselineError=undefined;
    return world;
  },Error('test world call cancelled: the world baseline was recaptured'));
  const normalizeOrigin=value=>typeof value==='string'?value.replace(/\/+$/,''):undefined;
  const checkpointBody=(name,opts={})=>{
    const body={name};
    if(opts?.allowNonQuiescent!==undefined){
      if(typeof opts.allowNonQuiescent!=='boolean')throw TypeError('allowNonQuiescent must be a boolean');
      if(opts.allowNonQuiescent)body.allowNonQuiescent=true;
    }
    return body;
  };
  const checkpoint=async(name,opts={})=>{
    const resolved=name===undefined?`cp-${++checkpointSeq}-${randomUUID().slice(0,8)}`:assertUserSnapshotName(name);
    await control('POST','/v1/sessions/default/snapshots',checkpointBody(resolved,opts));
    return resolved;
  };
  const restore=name=>{
    const resolved=assertUserSnapshotName(name);
    return queue.exclusive(async()=>{
      check(core);
      await restoreSnapshot(resolved);
      return world;
    },Error('test world call cancelled: the world state was restored'));
  };
  const deleteCheckpoint=async name=>{
    const resolved=assertUserSnapshotName(name);
    await control('DELETE',`/v1/sessions/default/snapshots/${encodeURIComponent(resolved)}`);
  };
  const ownedEnvTargets=new Set();
  let lastAppliedEnv={};
  const injectEnv=(target=process.env)=>{
    check(core);
    const env=core.current.environment;
    lastAppliedEnv=env;
    const keys=new Set([...emulatorVariables,...Object.keys(env)]);
    for(const skip of nonInjectableEnv)keys.delete(skip);
    let stack=globalEnvInjectionStacks.get(target);
    if(!stack){
      const previous=new Map();
      for(const key of keys){
        previous.set(key,Object.prototype.hasOwnProperty.call(target,key)?target[key]:undefined);
      }
      stack={previous,entries:[]};
      globalEnvInjectionStacks.set(target,stack);
    }else{
      for(const key of keys){
        if(!stack.previous.has(key)){
          stack.previous.set(key,Object.prototype.hasOwnProperty.call(target,key)?target[key]:undefined);
        }
      }
    }
    const entry={world,getEnv:()=>core.current?.environment??lastAppliedEnv};
    stack.entries.push(entry);
    ownedEnvTargets.add(target);
    applyEnvInjection(target,env);
    let restored=false;
    const restoreEnv=()=>{
      if(restored)return;
      restored=true;
      const currentStack=globalEnvInjectionStacks.get(target);
      if(!currentStack)return;
      const idx=currentStack.entries.indexOf(entry);
      if(idx===-1)return;
      const wasTop=idx===currentStack.entries.length-1;
      currentStack.entries.splice(idx,1);
      if(!currentStack.entries.some(e=>e.world===world))ownedEnvTargets.delete(target);
      if(!wasTop)return;
      if(currentStack.entries.length>0){
        const top=currentStack.entries[currentStack.entries.length-1];
        applyEnvInjection(target,top.getEnv());
      }else{
        globalEnvInjectionStacks.delete(target);
        for(const [key,prev] of currentStack.previous){
          if(prev===undefined)delete target[key];
          else target[key]=prev;
        }
      }
    };
    if(typeof Symbol.dispose==='symbol'){
      Object.defineProperty(restoreEnv,Symbol.dispose,{value:restoreEnv,enumerable:false});
    }
    return restoreEnv;
  };
  const parseDrainMaxMs=max=>{
    if(typeof max==='number'){
      if(!Number.isFinite(max)||max<0)throw TypeError('max must be a non-negative finite number of milliseconds or an ISO 8601 duration');
      return max;
    }
    if(typeof max==='string'){
      const m=/^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/i.exec(max.trim());
      if(m&&(m[1]||m[2]||m[3]||m[4])){
        return (((Number(m[1]??0)*24+Number(m[2]??0))*60+Number(m[3]??0))*60+Number(m[4]??0))*1000;
      }
    }
    throw TypeError('max must be a non-negative number of milliseconds or an ISO 8601 duration (e.g. "PT1H")');
  };
  const drainClock=async(settings={})=>{
    const {max='PT1H',timeoutSeconds=20,failOnFunctionError=false,maxRounds=100}=settings;
    const maxMs=parseDrainMaxMs(max);
    let advancedMs=0;
    let rounds=0;
    if(typeof failOnFunctionError!=='boolean')throw TypeError('failOnFunctionError must be a boolean');
    const failures=async()=>failureCounts(await control('GET','/v1/sessions/default/functions'));
    const before=failOnFunctionError&&functionsSelected(core.services)?await failures():null;
    const finish=async idle=>{
      if(before)checkFailures(before,await failures(),'clock.drain');
      return {rounds,advancedMs,idle};
    };
    while(rounds<maxRounds){
      rounds++;
      // First probe whether all work is already idle without blocking on delayed tasks/retries.
      let details;
      try{
        const idle=await awaitIdle({scope:'all',timeoutSeconds:0});
        return finish(idle);
      }catch(err){
        if(err?.status!==504||!err.details)throw err;
        details=err.details;
      }
      // If runnable work exists right now, let it settle before advancing the clock.
      const runnableNow=Number(details.running??0)+Number(details.pending??0)+Number(details.tasksInFlight??0)+Number(details.tasks?.runnable??0);
      if(runnableNow>0){
        try{
          await awaitIdle({scope:'runnable',timeoutSeconds});
        }catch(err){
          if(err?.status!==504||!err.details)throw err;
          details=err.details;
        }
        try{
          const idle=await awaitIdle({scope:'all',timeoutSeconds:0});
          return finish(idle);
        }catch(err){
          if(err?.status!==504||!err.details)throw err;
          details=err.details;
        }
      }
      const waiting=Array.isArray(details.tasks?.waiting)?details.tasks.waiting:[];
      const eligibleRaw=Number(details.tasks?.nextEligibleMillis);
      let exactWaitMs=Number.isFinite(eligibleRaw)&&eligibleRaw>0?eligibleRaw:null;
      let partialSample=false;
      if(exactWaitMs===null){
        const candidates=waiting.map(w=>Number(w?.waitMillis)).filter(n=>Number.isFinite(n)&&n>0);
        if(Number(details.tasks?.excluded??details.tasks?.future??0)>0||waiting.some(w=>typeof w?.scheduleTime==='string')){
          const sessionRes=await control('GET','/v1/sessions/default');
          const nowMs=Date.parse(sessionRes?.clock?.clock??'');
          if(Number.isFinite(nowMs)){
            for(const w of waiting){
              const ts=Date.parse(w?.scheduleTime??'');
              if(Number.isFinite(ts)&&ts>nowMs)candidates.push(ts-nowMs);
            }
          }
        }
        if(candidates.length>0){
          exactWaitMs=Math.min(...candidates);
          partialSample=Number(details.tasks?.omitted??0)>0;
        }
      }
      const remainingMs=maxMs-advancedMs;
      let nextStepMs;
      if(exactWaitMs!==null){
        if(exactWaitMs>remainingMs){
          if(!partialSample){
            throw Error(`clock.drain exceeded max budget (${maxMs}ms) while work remained outstanding`);
          }
          if(remainingMs<=0){
            throw Error(`clock.drain exceeded max budget (${maxMs}ms) while work remained outstanding`);
          }
          nextStepMs=Math.min(remainingMs,5000);
        }else{
          nextStepMs=Math.min(remainingMs,Math.max(1,exactWaitMs));
        }
      }else{
        if(remainingMs<=0){
          throw Error(`clock.drain exceeded max budget (${maxMs}ms) while work remained outstanding`);
        }
        const fallback=Number(details.retryWaiting??0)>0?5000:1000;
        nextStepMs=Math.min(remainingMs,fallback);
      }
      await advanceAndSettle(nextStepMs,{scope:'runnable',timeoutSeconds,failOnFunctionError});
      advancedMs+=nextStepMs;
      if(advancedMs>=maxMs||rounds>=maxRounds){
        try{
          const idle=await awaitIdle({scope:'all',timeoutSeconds:0});
          return finish(idle);
        }catch(err){
          if(err?.status!==504||!err.details)throw err;
        }
        if(advancedMs>=maxMs){
          throw Error(`clock.drain exceeded max budget (${maxMs}ms) while work remained outstanding`);
        }
      }
    }
    throw Error(`clock.drain exceeded maxRounds (${maxRounds}) while work remained outstanding`);
  };
  const world={
    get generation(){return core.generation;},
    get uiUrl(){check(core);return core.current.descriptor.uiUrl??undefined;},
    get hostingUrl(){check(core);return normalizeOrigin(core.current.descriptor.hostingUrl);},
    get hostingSites(){check(core);return Object.freeze(core.current.hostingSites.map(entry=>Object.freeze({site:entry.site,url:normalizeOrigin(entry.url)})));},
    get endpoints(){check(core);return core.current.endpoints;},
    get environment(){check(core);return core.current.environment;},
    get sdkConfig(){
      check(core);
      const projectId=core.config.daemon.authProject;
      const apiKeys=core.config.auth?.apiKeys;
      const apiKey=Array.isArray(apiKeys)&&typeof apiKeys[0]==='string'&&apiKeys[0].length>0?apiKeys[0]:'fake-api-key';
      const defaultBucket=core.config.storage?.defaultBucket;
      const storageBucket=defaultBucket==='firebasestorage.app'?`${projectId}.firebasestorage.app`:`${projectId}.appspot.com`;
      return Object.freeze({projectId,apiKey,storageBucket});
    },
    async wireBrowser(target,settings={}){
      if(typeof target?.addInitScript!=='function')throw TypeError('target must provide addInitScript');
      if(!settings||typeof settings!=='object'||Array.isArray(settings))throw TypeError('options must be an object');
      const {globalName='__FIREEMU__'}=settings;
      if(typeof globalName!=='string'||!globalName.trim()||['__proto__','constructor','prototype'].includes(globalName))throw TypeError('globalName must be a non-empty string other than __proto__, constructor or prototype');
      const {endpoints,sdkConfig,projectId}=world;
      const profile=core.config.profile??'strict';
      await target.addInitScript(({name,payload})=>{window[name]=payload;},{name:globalName,payload:{endpoints,sdkConfig,projectId,profile}});
    },
    injectEnv,
    get directory(){return directory;},
    control,
    clock:Object.freeze({
      get:()=>control('GET','/v1/sessions/default'),
      now:async()=>{
        const res=await control('GET','/v1/sessions/default');
        return new Date(res.clock.clock);
      },
      set:(instant,{allowBackwards=false}={})=>control('POST','/v1/sessions/default/clock:set',{instant,allowBackwards}),
      advance:async(duration,options)=>control('POST','/v1/sessions/default/clock:advance',advanceBody(duration,options)),
      to:async(anchor,options)=>control('POST','/v1/sessions/default/clock:set',toBody(anchor,options)),
      advanceTo:instant=>control('POST','/v1/sessions/default/clock:advanceTo',{instant}),
      runDue:(budget=1000)=>control('POST','/v1/sessions/default/clock:runDue',{budget}),
      advanceAndSettle,
      drain:drainClock,
    }),
    snapshots:Object.freeze({
      list:async()=>{
        const res=await control('GET','/v1/sessions/default/snapshots');
        if(res&&typeof res==='object'&&Array.isArray(res.snapshots)){
          return {...res,snapshots:res.snapshots.filter(entry=>entry?.name!==BASELINE_SNAPSHOT)};
        }
        return res;
      },
      create:(name,opts={})=>control('POST','/v1/sessions/default/snapshots',checkpointBody(assertUserSnapshotName(name),opts)),
      restore:name=>restore(name),
      delete:name=>control('DELETE',`/v1/sessions/default/snapshots/${encodeURIComponent(assertUserSnapshotName(name))}`),
    }),
    firestore:Object.freeze({
      get assertHeaders(){
        check(core);
        const token=core.current.descriptor.assertionToken;
        return token?Object.freeze({'x-fireemu-assertion-token':token}):null;
      },
      get assertHost(){check(core);return core.current.descriptor.firestoreAssertHost??null;},
      get assertAddress(){
        const host=world.firestore.assertHost;
        if(!host)return null;
        const url=new URL('http://'+host);
        return Object.freeze({host:url.hostname,port:Number(url.port)});
      },
      assertSettings(){
        const host=world.firestore.assertHost;
        if(!host)throw Error('Firestore assertion port is disabled. Select Firestore and set firestore.assertionPort to true.');
        const override=process.env.FIRESTORE_EMULATOR_HOST;
        if('FIRESTORE_EMULATOR_HOST' in process.env&&override!==host)
          throw Error('FIRESTORE_EMULATOR_HOST overrides settings.host in @google-cloud/firestore. Unset it, or use world.firestore.assertHeaders as customHeaders only with this world’s main Firestore emulator host when available.');
        return {host,ssl:false};
      },
      missingIndexes:()=>control('GET','/v1/sessions/default/firestore/missingIndexes'),
      clearMissingIndexes:()=>control('DELETE','/v1/sessions/default/firestore/missingIndexes'),
    }),
    functions:Object.freeze({
      invocations:()=>control('GET','/v1/sessions/default/functions/history'),
      logs:()=>control('GET','/v1/sessions/default/functions/logs'),
    }),
    faults:createFaults(control),
    logs:()=>control('GET','/v1/sessions/default/functions/logs'),
    awaitIdle,
    resources:()=>control('GET','/v1/sessions/default/resources'),
    checkpoint,
    restore,
    deleteCheckpoint,
    resetState,
    rebaseline,
    get snapshotStats(){return Object.freeze({initial:core.snapshotLog.initial,generations:Object.freeze([...core.snapshotLog.generations])});},
    reset:(resetOptions={})=>{
      const mode=resetOptions?.mode??'restart';
      if(mode==='state')return resetState();
      if(mode!=='restart')throw TypeError('reset mode must be "restart" or "state"');
      return queue.exclusive(async()=>{
        check(core);
        await core.restart(restoreBaseline);
        lastCheckedFailures=failureCounts();
        lastAppliedEnv=core.current.environment;
        for(const target of ownedEnvTargets){
          const stack=globalEnvInjectionStacks.get(target);
          if(stack&&stack.entries.length>0&&stack.entries[stack.entries.length-1].world===world){
            applyEnvInjection(target,core.current.environment);
          }
        }
        return world;
      },Error('test world call cancelled: the world was reset'));
    },
    clone:cloneOptions=>cloneWorld(core,cloneOptions),
    dispose:()=>{core.closing=true;return queue.exclusive(async()=>{if(core.disposed)return;await core.release();core.disposed=true;},Error('test world call cancelled: the world was disposed'));},
    async run(command,args=[],runOptions={}){
      await queue.settled();check(core);
      const active=core.current;
      const stdio=runOptions.stdio==='inherit'?['pipe','inherit','inherit','ipc']:['pipe','pipe','pipe','ipc'];
      const client=supervise(process.execPath,[fileURLToPath(new URL('./testing-process.mjs',import.meta.url)),command,...args],{cwd:runOptions.cwd??options.cwd??process.cwd(),env:{...emptyEnvironment(process.env),...emptyEnvironment(runOptions.env??{}),...active.environment},stdio,commandOwner:true});
      clients.add(client);
      const aborted=()=>{void stop(client).catch(()=>{});};
      runOptions.signal?.addEventListener('abort',aborted,{once:true});
      if(runOptions.signal?.aborted)aborted();
      try{
        const result=await client.exited;
        if(core.current!==active||core.closing)throw Error('test world command was retired with its generation');
        runOptions.signal?.throwIfAborted();
        if(result.error)throw result.error;
        if(result.code!==0){
          const stdout=client.output(),stderr=client.errorOutput();
          const parts=[];
          if(stderr.trim())parts.push(stderr.trim());
          if(stdout.trim())parts.push(parts.length?`stdout:\n${stdout.trim()}`:stdout.trim());
          const error=Error(`test world command exited ${result.code??result.signal}: ${parts.join('\n')}`);
          error.code=result.code??null;
          error.signal=result.signal??null;
          error.stdout=stdout;
          error.stderr=stderr;
          throw error;
        }
        return {...result,stdout:client.output(),stderr:client.errorOutput()};
      }finally{clients.delete(client);runOptions.signal?.removeEventListener('abort',aborted);}
    },
  };
  Object.defineProperty(world,'id',{value:core.id,enumerable:true});
  Object.defineProperty(world,'projectId',{value:core.config.daemon.authProject,enumerable:true});
  if(typeof Symbol.asyncDispose==='symbol'){
    Object.defineProperty(world,Symbol.asyncDispose,{value:()=>world.dispose(),enumerable:false});
  }
  return Object.freeze(world);
}

/** Create an independent emulator world; no method changes the parent's environment. */
export async function createTestWorld(options={}){
  options={...options,nodePathExcludes:Array.isArray(options.nodePathExcludes)?[...options.nodePathExcludes]:options.nodePathExcludes,config:typeof options.config==='object'?structuredClone(options.config):options.config,services:options.services?[...options.services]:undefined,env:{...(options.env??{...process.env,NODE_PATH:''})},clock:options.clock?{...options.clock}:undefined};
  if(options.hub!==undefined&&typeof options.hub!=='boolean')throw TypeError('hub must be a boolean');
  if(options.ui!==undefined&&typeof options.ui!=='boolean')throw TypeError('ui must be a boolean');
  const binary=resolveBinary(options.binaryPath?resolve(options.binaryPath):undefined);
  if(!binary)throw Error('fireemu could not start a test world: install the platform package or supply binaryPath');
  const timeout=options.startupTimeoutMs??60_000;
  if(!Number.isSafeInteger(timeout)||timeout<=0)throw TypeError('startupTimeoutMs must be a positive integer');
  const snapshotTimeout=options.snapshotTimeoutMs??60_000;
  if(!Number.isSafeInteger(snapshotTimeout)||snapshotTimeout<=0||snapshotTimeout>2147483647)throw TypeError('snapshotTimeoutMs must be a positive integer no greater than 2147483647');
  let services=options.services;
  if(services&&(!Array.isArray(services)||!services.length||services.some(name=>typeof name!=='string'||! /^(auth|firestore|storage|functions(?::[A-Za-z0-9_-]+)?|pubsub|database|appcheck|hosting)$/.test(name))))throw TypeError('services must name supported test-world services');
  const id=randomUUID();
  const directory=await mkdtemp(join(resolve(options.tempRoot??tmpdir()),'fireemu-world-'));
  let snapshot;
  const core=createCore({id,directory,options});
  const {clients,clones,snapshotLog}=core;
  let initialSnapshotTrees=[];
  const retiring=new Set();
  const retire=async()=>{
    if(core.current)retiring.add(core.current);
    core.current=undefined;
    // The clones run inside this daemon, so they end with it: only their commands and files are left to clean up.
    const [cloneResults,clientResults]=await Promise.all([Promise.allSettled([...clones].map(clone=>clone.dispose())),stopClients(clients)]);
    const daemonResults=await Promise.allSettled([...retiring].map(async active=>{
      await stop(active.process,options.shutdownTimeoutMs??5000);
      if(!clients.size&&!clones.size){await removeSnapshotTree(active.directory);retiring.delete(active);}
    }));
    const failures=[...cloneResults,...clientResults,...daemonResults].filter(result=>result.status==='rejected').map(result=>result.reason);
    if(failures.length)throw new AggregateError(failures,'test world retirement failed; cleanup can be retried');
  };
  const recordGeneration=(number,stats)=>{
    const entry=Object.freeze({generation:number,...stats});
    snapshotLog.generations.push(entry);
    logSnapshotStats(`generation ${number}`,entry);
  };
  const start=async(prepared,generationDirectory)=>{
    options.signal?.throwIfAborted();
    const next=core.generation+1;
    const readyFile=join(generationDirectory,'ready.json');
    const args=['up'];
    const {profile='strict',productionExact=false,firestore}=snapshot.config;
    if(profile==='strict'&&!productionExact&&firestore?.assertionPort===undefined)
      args.push('--firestore-assertion-port');
    if(prepared.hostingRootsPath)args.push('--test-world-hosting-roots',prepared.hostingRootsPath);
    args.push('--config',prepared.configPath,'--project',snapshot.config.daemon.authProject,'--only',services.join(','),'--ready-file',readyFile,'--owner-stdin','--log-verbosity','quiet');
    for(const name of ['firestore','http','storage','functions','eventarc','tasks','pubsub','database','logging'])args.push(`--${name}-port`,'0');
    if(services.includes('hosting'))args.push('--hosting-port','0');
    args.push('--hub-port',options.hub?'auto':'0');
    args.push('--ui-port',options.ui?'auto':'0');
    if(prepared.seed)args.push('--import',prepared.seed);
    const temporary=join(generationDirectory,'tmp');
    const environment={...emptyEnvironment(options.env??process.env),NODE_PATH:prepared.nodePath,TMPDIR:temporary,TEMP:temporary,TMP:temporary,FIREEMU_TEST_WORLD_ID:id,FIREEMU_TEST_WORLD_GENERATION:String(next)};
    ensureExecutable(binary.path);
    const daemon=supervise(binary.path,args,{cwd:prepared.cwd,env:environment,stdio:['pipe','pipe','pipe']});
    const active={process:daemon,directory:generationDirectory};core.current=active;
    const deadline=Date.now()+timeout;
    try{
      while(Date.now()<deadline){
        options.signal?.throwIfAborted();
        if(daemon.result())throw Error(`fireemu could not start test world: ${daemon.result().error?.message??daemon.errorOutput()??'daemon exited'}`);
        try{
          const descriptor=JSON.parse(await readFile(readyFile,'utf8'));
          if(descriptor.schemaVersion!==1||descriptor.pid!==daemon.child.pid||descriptor.projectId!==snapshot.config.daemon.authProject)throw Error('invalid test-world readiness descriptor');
          active.descriptor=descriptor;
          active.control=createControlClient({origin:descriptor.controlUrl,token:descriptor.controlToken,requestTimeoutMs:options.requestTimeoutMs});
          await requestFor(active,'GET','/health/ready',undefined,AbortSignal.timeout(Math.min(1000,timeout)));
          if(daemon.result())throw Error('daemon exited during test-world readiness');
          active.endpoints=endpoints(descriptor,active.control);
          active.hostingSites=Object.freeze((descriptor.hostingSites??[]).map(site=>Object.freeze(site)));
          active.environment=Object.freeze({...descriptor.environment,NODE_PATH:prepared.nodePath,TMPDIR:temporary,TEMP:temporary,TMP:temporary,FIREEMU_TEST_WORLD_ID:id,FIREEMU_TEST_WORLD_GENERATION:String(next)});
          await captureBaseline(active,timeout);
          core.generation=next;
          return;
        }catch(error){if(error.code!=='ENOENT'&&!(error instanceof SyntaxError)&&error.name!=='TimeoutError'&&error.name!=='TypeError')throw error;}
        await delay(10);
      }
      throw Error('fireemu test-world startup timed out');
    }catch(error){await retire();throw error;}
  };
  core.restart=async()=>{
    await retire();
    const next=core.generation+1,generationDirectory=join(directory,`generation-${next}`),budget=snapshotBudget(options,snapshotTimeout);
    const progress={phase:`generation ${next} preparation`,generation:next,startedAt:Date.now(),timeoutMs:snapshotTimeout,functionsSnapshotMode:options.functionsSnapshotMode??'copy',withFunctions:!snapshot.functionsSkipped,functionsConfigured:snapshot.functionsConfigured,trees:initialSnapshotTrees};
    let prepared;
    try{prepared=await prepareGeneration(snapshot,generationDirectory,budget.signal,progress);budget.check();recordGeneration(next,prepared.stats);}
    catch(error){const failure=snapshotFailure(error,budget.signal,progress);if(prepared)try{await removeSnapshotTree(generationDirectory);}catch(cleanupError){retainCleanupError(failure,cleanupError);}throw failure;}
    finally{budget.close();}
    await start(prepared,generationDirectory);
  };
  core.release=async()=>{await retire();await removeSnapshotTree(directory);};
  const budget=snapshotBudget(options,snapshotTimeout),generationDirectory=join(directory,'generation-1');
  const progress={phase:'initial input snapshot',startedAt:Date.now(),timeoutMs:snapshotTimeout,functionsSnapshotMode:options.functionsSnapshotMode??'copy',trees:[]};
  try{
    snapshot=await snapshotInputs(options,directory,budget.signal,progress);
    initialSnapshotTrees=[...progress.trees];
    snapshotLog.initial=Object.freeze({...snapshot.stats,functions:snapshot.functionsSkipped?'skipped':'included'});
    logSnapshotStats('initial',snapshotLog.initial);
    warnFunctionsCopy(progress.functionsSnapshotMode,initialSnapshotTrees);
    services??=[...new Set(['auth','firestore','storage',...(snapshot.functionsConfigured?['functions']:[]),...snapshot.declaredServices])];
    core.services=services;
    core.config=snapshot.config;
    progress.initial={...snapshot.stats,trees:initialSnapshotTrees};
    progress.phase='generation 1 preparation';
    progress.generation=1;
    progress.functionsConfigured=snapshot.functionsConfigured;
    const prepared=await prepareGeneration(snapshot,generationDirectory,budget.signal,progress);
    budget.check();
    recordGeneration(1,prepared.stats);
    budget.close();
    await start(prepared,generationDirectory);
    return assembleWorld(core);
  }catch(error){
    const failure=snapshotFailure(error,budget.signal,progress);
    budget.close();
    try{await retire();}catch(cleanupError){retainCleanupError(failure,cleanupError);}
    try{await removeSnapshotTree(directory);}catch(cleanupError){retainCleanupError(failure,cleanupError);}
    throw failure;
  }
}

/** Always join disposal, including when the test callback rejects. */
export async function withTestWorld(options,callback){
  const world=await createTestWorld(options);
  try{return await callback(world);}finally{await world.dispose();}
}

/** Clone `parent` for one callback and always dispose the clone, including when the callback rejects. */
export async function withClonedWorld(parent,options,callback){
  if(typeof options==='function'&&callback===undefined)[options,callback]=[undefined,options];
  if(typeof callback!=='function')throw TypeError('withClonedWorld takes a parent world, optional clone options and a callback');
  const world=await parent.clone(options);
  try{return await callback(world);}finally{await world.dispose();}
}
