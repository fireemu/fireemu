// Snapshot caller-owned input once; each generation gets its own writable copy.
import { constants as fsConstants, copyFile as fsCopyFile, createReadStream, createWriteStream } from 'node:fs';
import fsp, { mkdir, open, readFile, writeFile, realpath, symlink, lstat, stat, unlink, readdir, readlink, chmod, rm } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { pipeline } from 'node:stream/promises';
import { basename, dirname, join, resolve, relative, sep, delimiter, isAbsolute } from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { resolveBinary, ensureExecutable } from './binary.mjs';
import { normalizeInlineConfig } from './testing-config.mjs';

const runFile = promisify(execFile);
const copyFileAsync = promisify(fsCopyFile);

function checkSignal(signal){signal?.throwIfAborted();}

function combineSignals(signals){
  const controller=new AbortController();
  const removers=[];
  let disposed=false;
  const dispose=()=>{
    if(disposed)return;
    disposed=true;
    for(const remove of removers)remove();
    removers.length=0;
  };
  const relay=signal=>{
    if(!controller.signal.aborted)controller.abort(signal.reason);
    dispose();
  };
  for(const signal of signals){
    if(!signal)continue;
    if(signal.aborted){relay(signal);break;}
    const listener=()=>relay(signal);
    signal.addEventListener('abort',listener,{once:true});
    removers.push(()=>signal.removeEventListener('abort',listener));
    if(signal.aborted){relay(signal);break;}
  }
  return {signal:controller.signal,dispose};
}

/** Whether the selected services need the Functions sources and dependencies in the snapshot. */
export function functionsSelected(services){
  return services===undefined||services.some(name=>name==='functions'||name.startsWith('functions:'));
}

// Copy-on-write support, by platform. Node's copyFile reflinks on Linux file systems that allow it
// (btrfs, XFS) but only copies data on macOS, where `cp -c` clones each file with clonefile(2).
// A failed clone always falls back to a real copy, so every generation owns its bytes.
// Internal: tests replace these to exercise each path on any platform.
export const cloneSupport={
  file:process.platform==='linux'||process.platform==='darwin',
  tree:process.platform==='darwin'||process.platform==='linux',
  treeCommand:'/bin/cp',
  treeArguments:(source,destination)=>process.platform==='linux'?['--reflink=always','-R','-p',source,destination]:['-c','-R','-p',source,destination],
};

// Internal bound shared by portable snapshots and deterministic copy benchmarks.
export const copySupport={maxConcurrentFiles:16,streamCopyThresholdBytes:1024*1024};

/** Counters for one snapshot or generation copy; `noClone` remembers source devices that cannot clone. */
function createCopyStats(){
  const stats={files:0,directories:0,symlinks:0,bytes:0,cloned:0};
  Object.defineProperty(stats,'noClone',{value:new Set()});
  return stats;
}
function copyMethod(stats){
  if(stats.files===0||stats.cloned===0)return 'copy';
  return stats.cloned===stats.files?'clone':'mixed';
}
function reportStats(stats,started,method=copyMethod(stats)){
  return Object.freeze({files:stats.files,directories:stats.directories,symlinks:stats.symlinks,bytes:stats.bytes,method,elapsedMs:Math.round(performance.now()-started)});
}
function totalsOf(stats){return {files:stats.files,directories:stats.directories,symlinks:stats.symlinks,bytes:stats.bytes};}

function retainCleanupError(error,cleanupError){
  if(error&&typeof error==='object')try{error.cleanupError=cleanupError;}catch{}
}

export async function readRegularFile(path,signal,openFile=open){
  const flags=fsConstants.O_RDONLY|(fsConstants.O_NONBLOCK??0);
  checkSignal(signal);
  const handle=await openFile(path,flags);
  try{
    checkSignal(signal);
    const info=await checked(signal,()=>handle.stat());
    if(!info.isFile())throw Error(`configuration input must be a regular file: ${JSON.stringify(path)}`);
    return await checked(signal,()=>handle.readFile({encoding:'utf8',signal}));
  }finally{await handle.close();}
}

export async function removeSnapshotTree(root){
  if(process.platform!=='win32'){
    try{await rm(root,{recursive:true,force:true});return;}
    catch(error){if(error.code!=='EACCES'&&error.code!=='EPERM')throw error;}
  }
  const makeWritable=async path=>{
    try{
      const info=await lstat(path);
      if(!info.isDirectory()||info.isSymbolicLink())return;
      await chmod(path,0o700);
      for(const entry of await readdir(path,{withFileTypes:true})){
        if(entry.isDirectory())await makeWritable(join(path,entry.name));
      }
    }catch(error){if(error.code!=='ENOENT')throw error;}
  };
  await makeWritable(root);
  await rm(root,{recursive:true,force:true});
}

async function checked(signal,operation){
  checkSignal(signal);
  const value=await operation();
  checkSignal(signal);
  return value;
}

async function mapWithLimit(items,limit,fn,shouldStop=()=>false){
  const results=new Array(items.length);
  let cursor=0;
  const workerCount=Math.min(limit,items.length);
  const workers=Array.from({length:workerCount},async()=>{
    while(cursor<items.length&&!shouldStop()){
      const index=cursor++;
      try{results[index]={status:'fulfilled',value:await fn(items[index],index)};}
      catch(reason){results[index]={status:'rejected',reason};}
    }
  });
  await Promise.all(workers);
  return results;
}

async function restoreDirectoryModes(directories,signal){
  const touched=[];
  const limit=Number.isSafeInteger(copySupport.maxConcurrentFiles)&&copySupport.maxConcurrentFiles>=1?copySupport.maxConcurrentFiles:16;
  let failed=false;
  try{
    checkSignal(signal);
    const writable=[],restricted=[];
    for(const entry of directories){
      if((entry[1]&0o700)===0o700)writable.push(entry);
      else restricted.push(entry);
    }
    if(writable.length){
      const results=await mapWithLimit(writable,limit,async([path,mode])=>{
        checkSignal(signal);
        touched.push(path);
        try{return await checked(signal,()=>chmod(path,mode));}
        catch(error){failed=true;throw error;}
      },()=>failed||Boolean(signal?.aborted));
      for(const result of results)if(result?.status==='rejected')throw result.reason;
      checkSignal(signal);
    }
    for(const [path,mode] of restricted){
      checkSignal(signal);
      touched.push(path);
      await checked(signal,()=>chmod(path,mode));
    }
  }catch(error){
    if(touched.length)await mapWithLimit(touched,limit,path=>chmod(path,0o700).catch(()=>{}));
    throw error;
  }
}

async function streamCopy(input,output,info,signal){
  const inputStream=createReadStream(input,{signal});
  const outputStream=createWriteStream(output,{flags:'wx',mode:info.mode&0o777});
  await pipeline(inputStream,outputStream,{signal});
}

// A source device that refuses a clone is copied normally from then on; the real copy reports
// genuine I/O errors.
async function copyRegularFile(input,output,info,{signal,stats,treeStats}){
  let cloned=false,usedCopyFile=false;
  if(cloneSupport.file&&!stats.noClone.has(info.dev)){
    try{
      checkSignal(signal);
      await fsp.copyFile(input,output,fsConstants.COPYFILE_FICLONE_FORCE|fsConstants.COPYFILE_EXCL);
      cloned=true;
      usedCopyFile=true;
    }catch(error){
      checkSignal(signal);
      stats.noClone.add(info.dev);
      await rm(output,{force:true});
    }
  }
  if(!cloned){
    const threshold=copySupport.streamCopyThresholdBytes??(1024*1024);
    if(info.size>0&&info.size<threshold){
      checkSignal(signal);
      await copyFileAsync(input,output,fsConstants.COPYFILE_EXCL);
      usedCopyFile=true;
    }else{
      await streamCopy(input,output,info,signal);
    }
  }
  checkSignal(signal);
  if(!usedCopyFile||process.platform==='win32'||(info.mode&0o7000)!==0)await checked(signal,()=>chmod(output,info.mode&0o777));
  stats.files++;stats.bytes+=info.size;
  if(treeStats){treeStats.files++;treeStats.bytes+=info.size;}
  if(cloned)stats.cloned++;
}

async function copyInputTree(source,destination,{signal,dereference=true,filter,directoryModes,stats=createCopyStats(),treeStats}={}){
  const directories=[];
  const maxConcurrentFiles=copySupport.maxConcurrentFiles;
  if(!Number.isSafeInteger(maxConcurrentFiles)||maxConcurrentFiles<1)throw RangeError('portable snapshot copy bound must be a positive safe integer');
  const activeCopies=new Set();
  const combined=combineSignals([signal]);
  const copySignal=combined.signal;
  let copyFailed=false,copyError;
  let nextCopy=0,failedCopy=Infinity;
  const stopCopies=(error,index=nextCopy)=>{
    if(index>=failedCopy)return;
    copyFailed=true;
    copyError=error;
    failedCopy=index;
  };
  const checkCopyState=()=>{
    if(copyFailed)throw copyError;
    checkSignal(signal);
  };
  const settleOneCopy=async()=>{
    await Promise.race(activeCopies);
    checkCopyState();
  };
  const copyLeaf=async(input,output,info)=>{
    checkCopyState();
    while(activeCopies.size>=maxConcurrentFiles)await settleOneCopy();
    checkCopyState();
    const index=nextCopy++;
    let operation;
    operation=(async()=>{
      try{await copyRegularFile(input,output,info,{signal:copySignal,stats,treeStats});}
      catch(error){
        // Earlier leaves must finish: their errors precede this one in serial traversal.
        stopCopies(error,index);
        await fsp.rm(output,{force:true}).catch(()=>{});
      }
    })();
    activeCopies.add(operation);
    void operation.then(()=>activeCopies.delete(operation));
  };
  const visit=async(input,output,ancestors=new Set(),parentReady=false)=>{
    checkCopyState();
    let info=await checked(signal,()=>lstat(input));
    if(filter&&!await checked(signal,()=>filter(input,info)))return;
    if(info.isSymbolicLink()){
      if(!dereference){
        const value=await checked(signal,()=>readlink(input));
        let kind;
        if(process.platform==='win32'){
          kind=(await checked(signal,()=>stat(input))).isDirectory()?(isAbsolute(value)?'junction':'dir'):'file';
        }
        if(!parentReady)await checked(signal,()=>mkdir(dirname(output),{recursive:true,mode:0o700}));
        await checked(signal,()=>symlink(value,output,kind));
        stats.symlinks++;
        return;
      }
      const canonical=await checked(signal,()=>realpath(input));
      if(ancestors.has(canonical))throw Error(`Cannot copy cyclic dependency link ${JSON.stringify(input)}`);
      info=await checked(signal,()=>stat(canonical));
      input=canonical;
    }
    if(info.isDirectory()){
      await checked(signal,()=>mkdir(output,{recursive:true,mode:0o700}));
      const entries=await checked(signal,()=>readdir(input,{withFileTypes:true}));
      const nextAncestors=new Set(ancestors);
      if(dereference){
        const canonical=await checked(signal,()=>realpath(input));
        if(nextAncestors.has(canonical))throw Error(`Cannot copy cyclic dependency directory ${JSON.stringify(input)}`);
        nextAncestors.add(canonical);
      }
      for(const entry of entries){
        checkSignal(signal);
        await visit(join(input,entry.name),join(output,entry.name),nextAncestors,true);
      }
      directories.push([output,info.mode&0o7777]);
      stats.directories++;
      return;
    }
    if(!info.isFile())throw Error(`Cannot copy unsupported non-regular input ${JSON.stringify(input)}`);
    if(!parentReady)await checked(signal,()=>mkdir(dirname(output),{recursive:true,mode:0o700}));
    await copyLeaf(input,output,info);
  };
  try{
    try{await visit(source,destination);}
    catch(error){stopCopies(error);}
    await Promise.all(activeCopies);
    if(copyFailed)throw copyError;
    if(directoryModes)directoryModes.push(...directories);
    else await restoreDirectoryModes(directories,signal);
  }finally{combined.dispose();}
}

async function readConfiguration(path, options, signal) {
  const format = path.toLowerCase().endsWith('.toml') ? 'TOML' : 'JSON';
  try {
    if (format === 'JSON') return JSON.parse(await readRegularFile(path,signal));
    const binary = resolveBinary(options.binaryPath ? resolve(options.binaryPath) : undefined);
    if (!binary) throw Error('install the fireemu platform package or supply binaryPath');
    ensureExecutable(binary.path);
    // Use the CLI parser so TOML types and rejection rules cannot drift between callers.
    const { stdout } = await runFile(binary.path, ['__test-world-config', path], {
      encoding: 'utf8', windowsHide: true, timeout: options.snapshotTimeoutMs ?? 60_000,
      killSignal: 'SIGKILL', maxBuffer: 16 * 1024 * 1024, signal,
    });
    return JSON.parse(stdout);
  } catch (cause) {
    throw Error(`Cannot read ${format} configuration ${JSON.stringify(path)}: ${cause.stderr?.trim() || cause.message}`, { cause });
  }
}

export async function snapshotInputs(options, root, signal=options.signal, progress=undefined) {
  checkSignal(signal);
  const started=performance.now();
  const stats=createCopyStats();
  // Functions sources and dependencies are copied only when a selected service loads them. The
  // daemon ignores configured Functions when `--only` omits them, so nothing else depends on them.
  const withFunctions=functionsSelected(options.services);
  const functionsSnapshotMode=options.functionsSnapshotMode??'copy';
  if(!['copy','symlink-deps','in-place'].includes(functionsSnapshotMode)){
    throw TypeError('functionsSnapshotMode must be "copy", "symlink-deps", or "in-place"');
  }
  if(progress){
    progress.phase='initial input snapshot';
    progress.functionsSnapshotMode=functionsSnapshotMode;
    progress.withFunctions=withFunctions;
    progress.current=stats;
    progress.trees??=[];
    progress.activeTree=undefined;
  }
  const withTreeProgress=async(kind,source,fn,{symlinkable=false,forFunctions=false}={})=>{
    if(!progress)return fn(undefined);
    const previous=progress.activeTree;
    const treeStats={kind,source,files:0,bytes:0,symlinkable,forFunctions,startedAt:performance.now()};
    progress.activeTree=treeStats;
    try{
      const result=await fn(treeStats);
      treeStats.elapsedMs=Math.round(performance.now()-treeStats.startedAt);
      progress.trees.push(treeStats);
      if(progress.activeTree===treeStats)progress.activeTree=previous;
      return result;
    }catch(error){
      treeStats.elapsedMs=Math.round(performance.now()-treeStats.startedAt);
      progress.trees.push(treeStats);
      throw error;
    }
  };
  const cwd=resolve(options.cwd??process.cwd());
  const firebasePath=options.firebaseJson&&resolve(cwd,options.firebaseJson);
  const firebaseInput=firebasePath?JSON.parse(await readRegularFile(firebasePath,signal)):undefined;
  let declaredServices=[];
  let withHosting=options.services?.includes('hosting')??false;
  const nodePathExcludes=options.nodePathExcludes===undefined?[]:options.nodePathExcludes;
  const packageName=value=>{
    if(typeof value!=='string'||value.includes('\\')||value.includes('\0'))return false;
    const parts=value.split('/');
    return (value.startsWith('@')?parts.length===2&&parts[0].length>1:parts.length===1)
      &&parts.every((part,index)=>part!=='.'&&part!=='..'&&/^[a-zA-Z0-9._~-]+$/.test(index===0&&value.startsWith('@')?part.slice(1):part));
  };
  if(!Array.isArray(nodePathExcludes)||!nodePathExcludes.every(packageName))throw TypeError('nodePathExcludes must be an array of unscoped or scoped package names');
  const privateRoot=await checked(signal,()=>realpath(root));
  const baseline=join(root,'baseline');
  await checked(signal,()=>mkdir(baseline,{mode:0o700}));
  let sequence=0;
  const directoryModes=[];
  const relocationLinks=[];
  const nodePathRoots=new Set();
  if(withFunctions&&options.env?.NODE_PATH){
    for(const entry of options.env.NODE_PATH.split(delimiter).filter(Boolean)){
      try{nodePathRoots.add(await checked(signal,()=>realpath(resolve(cwd,entry))));}
      catch(error){if(signal?.aborted)throw error;}
    }
  }
  let hostingRootsPath;
  const writeTracked=async(path,text)=>{
    let before;
    try{before=(await stat(path)).size;}catch(error){if(error.code!=='ENOENT')throw error;}
    await checked(signal,()=>writeFile(path,text,{mode:0o600}));
    if(before===undefined)stats.files++;
    stats.bytes+=Buffer.byteLength(text)-(before??0);
  };
  const copyFile=async(value,base)=>{
    if(typeof value!=='string')return value;
    const destination=join(baseline,`input-${sequence++}-${basename(value)}`);
    await copyInputTree(resolve(base,value),destination,{signal,dereference:true,directoryModes,stats});
    return destination;
  };
  const graph=new Map();
  const inside=(parent,path)=>{const suffix=relative(parent,path);return suffix===''||(!suffix.startsWith(`..${sep}`)&&suffix!=='..'&&!isAbsolute(suffix));};
  const capturedOwner=target=>{
    // Windows relative paths compare case-insensitively, unlike Map keys.
    if(process.platform==='win32')return [...graph].filter(([original])=>inside(original,target)).sort((a,b)=>b[0].length-a[0].length)[0];
    let ancestor=target;
    for(;;){
      const destination=graph.get(ancestor);
      if(destination!==undefined)return [ancestor,destination];
      const parent=dirname(ancestor);
      if(parent===ancestor)return;
      ancestor=parent;
    }
  };
  const omitted=new Set();
  const SYMLINK_DEP_DIRS=new Set(['node_modules','.venv','venv']);
  const PYTHON_VENV_DIRS=new Set(['.venv','venv']);
  const isPythonCodebaseRoot=async dir=>{
    // Match native codebase_language(): package.json takes precedence over Python markers.
    try{
      const pkg=await checked(signal,()=>lstat(join(dir,'package.json')));
      if(pkg.isFile()||pkg.isSymbolicLink())return false;
    }catch(error){if(error.code!=='ENOENT'&&error.code!=='ENOTDIR')throw error;}
    for(const marker of ['requirements.txt','pyproject.toml']){
      try{
        const info=await checked(signal,()=>lstat(join(dir,marker)));
        if(info.isFile()||info.isSymbolicLink())return true;
      }catch(error){if(error.code!=='ENOENT'&&error.code!=='ENOTDIR')throw error;}
    }
    return false;
  };
  const captureTree=async(source,destination,excludes=[],{symlinkDeps=false,isFunctionsRoot=false,treeKind='dependency tree',symlinkable=false,forFunctions=false}={})=>{
    try{
      const canonical=await checked(signal,()=>realpath(source));
      const pythonRoot=isFunctionsRoot&&!symlinkDeps&&await isPythonCodebaseRoot(canonical);
      graph.set(canonical,destination);
      const links=[];
      const externalDepLinks=[];
      await withTreeProgress(treeKind,canonical,treeStats=>copyInputTree(canonical,destination,{signal,dereference:false,directoryModes,stats,treeStats,filter:(path,info)=>{
        if(excludes.includes(path)){omitted.add(path);return false;}
        const name=basename(path);
        if(['.git','.worktree'].includes(name))return false;
        // Python virtual environments embed absolute interpreter paths and symlinks that break
        // when relocated, so always link top-level venv/.venv inside a Python codebase even in
        // default copy mode (while leaving non-Python codebases untouched).
        const linkThisDep=symlinkDeps
          ?SYMLINK_DEP_DIRS.has(name)
          :(pythonRoot&&dirname(path)===canonical&&PYTHON_VENV_DIRS.has(name));
        if(linkThisDep&&path!==canonical&&(info.isDirectory()||info.isSymbolicLink())){
          externalDepLinks.push([path,join(destination,relative(canonical,path))]);
          return false;
        }
        if(treeStats&&isFunctionsRoot&&!symlinkDeps&&path!==canonical&&SYMLINK_DEP_DIRS.has(name)&&(info.isDirectory()||info.isSymbolicLink())){
          treeStats.symlinkable=true;
        }
        if(info.isSymbolicLink())links.push([path,join(destination,relative(canonical,path))]);
        return true;
      }}),{symlinkable,forFunctions});
      for(const [sourceDep,targetDep] of externalDepLinks){
        const resolvedDep=await checked(signal,()=>realpath(sourceDep));
        const depStat=await checked(signal,()=>lstat(resolvedDep));
        const kind=depStat.isDirectory()?(process.platform==='win32'?'junction':'dir'):'file';
        await checked(signal,()=>symlink(resolvedDep,targetDep,kind));
        stats.symlinks++;
      }
      for(const [sourceLink,targetLink] of links){
        let linkValue;
        try{
          linkValue=await checked(signal,()=>readlink(sourceLink));
          const target=await checked(signal,()=>realpath(sourceLink));
          const linkedExcludes=excludes.filter(path=>inside(sourceLink,path)).map(path=>join(target,relative(sourceLink,path)));
          if([...omitted].some(path=>inside(path,target)))throw Error(`Retained link ${JSON.stringify(sourceLink)} requires excluded NODE_PATH package content ${JSON.stringify(target)}; remove that package from nodePathExcludes`);
          let copied;
          const owner=capturedOwner(target);
          if(owner&&linkedExcludes.length)throw Error(`Cannot apply nodePathExcludes through linked scope ${JSON.stringify(sourceLink)}: target ${JSON.stringify(target)} was already captured; narrow env.NODE_PATH instead`);
          if(owner){const [original,snapshot]=owner;copied=join(snapshot,relative(original,target));}
          else{
            if(graph.size>=4096)throw Error('Functions dependency graph exceeds the snapshot budget');
            // pnpm packages resolve dependencies from their enclosing node_modules,
            // including siblings that are not explicit links inside the package.
            let context=dirname(target);
            while(basename(context)!=='node_modules'&&dirname(context)!==context)context=dirname(context);
            if(basename(context)!=='node_modules')context=target;
            const destination=join(baseline,`linked-${sequence++}`,...(basename(context)==='node_modules'?['node_modules']:[]));
            const fromNodePath=treeKind==='NODE_PATH'||(treeKind==='linked dependency'&&!symlinkable);
            const insideDepDir=relative(canonical,sourceLink).split(sep).some(part=>SYMLINK_DEP_DIRS.has(part));
            await captureTree(context,destination,linkedExcludes,{treeKind:'linked dependency',symlinkable:!fromNodePath&&(symlinkable||insideDepDir),forFunctions});
            copied=join(destination,relative(context,target));
          }
          await checked(signal,()=>unlink(targetLink));
          const kind=(await checked(signal,()=>lstat(target))).isDirectory()?'dir':'file';
          await checked(signal,()=>symlink(process.platform==='win32'?copied:relative(dirname(targetLink),copied),targetLink,process.platform==='win32'&&kind==='dir'?'junction':kind));
          relocationLinks.push(relative(baseline,targetLink));
        }catch(cause){
          throw Error(`Cannot snapshot dependency link ${JSON.stringify(sourceLink)} -> ${JSON.stringify(linkValue)}: ${cause.message}`,{cause});
        }
      }
    }catch(cause){
      throw Error(`Cannot snapshot dependency tree ${JSON.stringify(source)}: ${cause.message}`,{cause});
    }
  };
  let hasFunctionsSource=false;
  const copySource=async(value,base)=>{
    if(typeof value!=='string')return value;
    const source=await checked(signal,()=>realpath(resolve(base,value)));
    if(inside(source,privateRoot))throw Error('world temporary directory must be outside the Functions source');
    hasFunctionsSource=true;
    if(functionsSnapshotMode==='in-place')return source;
    const symlinkDeps=functionsSnapshotMode==='symlink-deps';
    const dependencies=[];
    for(let ancestor=dirname(source),level=1;;ancestor=dirname(ancestor),level++){
      const modules=join(ancestor,'node_modules');
      try{if((await checked(signal,()=>stat(modules))).isDirectory())dependencies.push({modules,level});}catch(error){if(error.code!=='ENOENT')throw error;}
      if(dirname(ancestor)===ancestor)break;
    }
    const container=join(baseline,`functions-${sequence++}`);
    const depth=dependencies.at(-1)?.level??0;
    const destination=join(container,...Array(depth).fill('source'));
    await captureTree(source,destination,[],{symlinkDeps,isFunctionsRoot:true,treeKind:'functions source',forFunctions:true});
    for(const {modules,level} of dependencies){
      let ancestor=destination;for(let count=0;count<level;count++)ancestor=dirname(ancestor);
      const target=join(ancestor,'node_modules'),canonical=await checked(signal,()=>realpath(modules));
      if(symlinkDeps){
        await checked(signal,()=>symlink(canonical,target,process.platform==='win32'?'junction':'dir'));
        stats.symlinks++;
      }else if(graph.has(canonical)){
        await checked(signal,()=>symlink(process.platform==='win32'?graph.get(canonical):relative(ancestor,graph.get(canonical)),target,process.platform==='win32'?'junction':'dir'));
        relocationLinks.push(relative(baseline,target));
      }
      else await captureTree(modules,target,[],{treeKind:'ancestor node_modules',symlinkable:!nodePathRoots.has(canonical),forFunctions:true});
    }
    return destination;
  };
  const firebaseInputPath=(value,base)=>isAbsolute(value)?value:`${base}${sep}${value}`;
  const copyHostingPublic=async(sourcePath)=>{
    const destination=join(baseline,`hosting-${sequence++}`);
    let source;
    try{source=await checked(signal,()=>realpath(sourcePath));}
    catch(error){if(error.code==='ENOENT')return destination;throw error;}
    if(inside(source,privateRoot))throw Error('world temporary directory must be outside the Hosting public directory');
    if(!(await checked(signal,()=>stat(source))).isDirectory())throw Error(`hosting.public must be a directory: ${JSON.stringify(sourcePath)}`);
    await withTreeProgress('hosting public',source,treeStats=>copyInputTree(source,destination,{signal,dereference:false,directoryModes,stats,treeStats,filter:async (path,info)=>{
      if(!info.isSymbolicLink())return info.isDirectory()||info.isFile();
      // Preserve internal links so Hosting can check its ignore list against the resolved asset.
      if(isAbsolute(await checked(signal,()=>readlink(path))))return false;
      try{return inside(source,await checked(signal,()=>realpath(path)));}
      catch(error){if(['ENOENT','ELOOP','ENOTDIR'].includes(error.code))return false;throw error;}
    }}));
    return destination;
  };
  const snapshotFirebase=async(input,base)=>{
    checkSignal(signal);
    const isObject=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
    const hasPublic=site=>isObject(site)&&typeof site.public==='string'&&site.public.length>0;
    const hasHosting=hasPublic(input.hosting)||(Array.isArray(input.hosting)&&input.hosting.length>0&&input.hosting.every(hasPublic));
    const hasFunctions=isObject(input.functions)||(Array.isArray(input.functions)&&input.functions.length>0)||Boolean(options.functionsSource);
    declaredServices=['functions','pubsub','database','hosting','appcheck'].filter(name=>
      isObject(input.emulators?.[name])&&(name!=='functions'||hasFunctions)&&(name!=='hosting'||hasHosting));
    const selected=options.services??declaredServices;
    withHosting=selected.includes('hosting');
    const withDatabase=selected.includes('database');
    const value=structuredClone(input);
    for(const service of ['firestore','storage']){
      const sections=Array.isArray(value[service])?value[service]:[value[service]];
      for(const section of sections){if(!section)continue;for(const key of ['rules','indexes'])if(section[key])section[key]=await copyFile(section[key],base);}
    }
    if(isObject(value.remoteconfig)&&typeof value.remoteconfig.template==='string'&&value.remoteconfig.template.length>0){
      const rel=value.remoteconfig.template;
      if(!isAbsolute(rel)&&!rel.startsWith('/')&&!rel.endsWith('/')&&!rel.includes('\\')&&!rel.includes(':')&&!rel.split('/').includes('..')){
        const segments=rel.split('/').filter(Boolean);
        if(segments.length>0){
          let current=base,valid=true;
          for(let index=0;index<segments.length;index++){
            current=join(current,segments[index]);
            let info;
            try{info=await checked(signal,()=>lstat(current));}
            catch(error){if(['ENOENT','ENOTDIR'].includes(error.code)){valid=false;break;}throw error;}
            if(info.isSymbolicLink()||(index===segments.length-1?!info.isFile():!info.isDirectory())){valid=false;break;}
          }
          if(valid){
            const name=`remoteconfig-${sequence++}.json`;
            const text=await readRegularFile(current,signal,(path,flags)=>open(path,flags|(fsConstants.O_NOFOLLOW??0)));
            await writeTracked(join(baseline,name),text);
            value.remoteconfig.template=name;
          }
        }
      }
    }
    if(withDatabase){
      const databases=Array.isArray(value.database)?value.database:[value.database];
      for(const entry of databases){
        if(entry?.rules)entry.rules=await copyFile(await checked(signal,()=>realpath(firebaseInputPath(entry.rules,base))),base);
      }
    }
    if(withHosting){
      const sdk=join(base,'node_modules','firebase');
      let entries=[];
      try{entries=await checked(signal,()=>readdir(sdk,{withFileTypes:true}));}
      catch(error){if(error.code!=='ENOENT'&&error.code!=='ENOTDIR')throw error;}
      for(const entry of entries){
        if(!entry.isFile()||entry.name.includes('..')||(entry.name!=='package.json'&&!/^firebase-[a-zA-Z0-9_.-]+-compat\.js$/.test(entry.name)))continue;
        const target=join(baseline,'node_modules','firebase');
        await checked(signal,()=>mkdir(target,{recursive:true,mode:0o700}));
        const text=await readRegularFile(join(sdk,entry.name),signal,(path,flags)=>open(path,flags|(fsConstants.O_NOFOLLOW??0)));
        await writeTracked(join(target,entry.name),text);
      }
      const sites=Array.isArray(value.hosting)?value.hosting:[value.hosting];
      const hostingRoots=[];
      for(const site of sites){
        if(typeof site?.public!=='string')continue;
        hostingRoots.push(resolve(base,site.public));
        site.public=await copyHostingPublic(firebaseInputPath(site.public,base));
      }
      if(hostingRoots.length){
        hostingRootsPath=join(baseline,'hosting-roots.json');
        await writeTracked(hostingRootsPath,JSON.stringify(hostingRoots));
      }
    }
    if(withFunctions){
      const codebases=Array.isArray(value.functions)?value.functions:[value.functions];
      for(const codebase of codebases){
        if(!codebase||typeof codebase!=='object')continue;
        // Like the CLI, a declaration without a source names the `functions` directory.
        const source=codebase.source===undefined?'functions':codebase.source;
        if(source)codebase.source=await copySource(source,base);
      }
    }else delete value.functions;
    for(const emulator of Object.values(value.emulators??{}))if(emulator&&typeof emulator==='object'){emulator.host='127.0.0.1';emulator.port=0;}
    const path=join(baseline,'firebase.json');
    await writeTracked(path,JSON.stringify(value));
    // Storage target associations require the original project's alias file.
    await checked(signal,()=>rm(join(baseline,'.firebaserc'),{force:true}));
    try{await copyInputTree(join(base,'.firebaserc'),join(baseline,'.firebaserc'),{signal,directoryModes,stats});}catch(error){if(error.code!=='ENOENT')throw error;}
    return path;
  };
  const discoverConfig=async dir=>{
    const unix=process.platform!=='win32';
    let euid,sudoUid;
    if(unix){
      // Match CLI config_discovery.rs: never auto-discover from a world-writable working directory,
      // and only trust files owned by euid, root, or SUDO_UID (when euid===0) and not world-writable.
      try{
        const dirInfo=await checked(signal,()=>stat(dir));
        if((dirInfo.mode&0o002)!==0)return undefined;
      }catch(error){if(error.code==='ENOENT'||error.code==='EACCES')return undefined;throw error;}
      euid=typeof process.geteuid==='function'?process.geteuid():undefined;
      sudoUid=euid===0&&/^\d+$/.test(process.env.SUDO_UID??'')?Number(process.env.SUDO_UID):undefined;
    }
    for(const name of ['fireemu.toml','fireemu.json','firebase.json']){
      const candidate=join(dir,name);
      try{
        const info=await checked(signal,()=>stat(candidate));
        if(!info.isFile())continue;
        if(unix){
          const trustedOwner=euid===undefined||info.uid===euid||info.uid===0||(sudoUid!==undefined&&info.uid===sudoUid);
          if(!trustedOwner||(info.mode&0o002)!==0)return undefined;
        }
        return candidate;
      }catch(error){if(error.code!=='ENOENT'&&error.code!=='ENOTDIR')throw error;}
    }
  };
  let input;
  if(options.config===false)input={schemaVersion:1};
  else if(options.config!==undefined)input=normalizeInlineConfig(options.config);
  else if(options.firebaseJson!==undefined)input={schemaVersion:1};
  else input=(await discoverConfig(cwd))??{schemaVersion:1};
  let configBase=cwd;
  if(typeof input==='string'){const path=resolve(cwd,input);input=await readConfiguration(path,options,signal);configBase=dirname(path);}
  let config;
  if(input.schemaVersion===undefined){
    config={schemaVersion:1};
    if(!options.firebaseJson)config.firebaseJson=await snapshotFirebase(input,configBase);
  }
  else{
    config=structuredClone(input);
    if(!options.firebaseJson&&config.firebaseJson){const path=resolve(configBase,config.firebaseJson);config.firebaseJson=await snapshotFirebase(JSON.parse(await readRegularFile(path,signal)),dirname(path));}
    for(const [section,key] of [['rules','source'],['firestore','indexFile'],['firestore','textIndexDefinitionFile'],['storage','rules'],...(withFunctions?[['functions','manifest']]:[])]){
      if(config[section]?.[key])config[section][key]=await copyFile(config[section][key],cwd);
    }
    if(Array.isArray(config.storage?.signedUrlKeys)){
      for(let index=0;index<config.storage.signedUrlKeys.length;index++){
        const value=config.storage.signedUrlKeys[index];
        if(typeof value!=='string')continue;
        const source=resolve(cwd,value),destination=join(baseline,`input-${sequence++}-${basename(value)}`);
        const info=await checked(signal,()=>stat(source));
        if(!info.isFile())throw Error(`Cannot copy unsupported non-regular input ${JSON.stringify(source)}`);
        // Key files must be private from creation; cloning would inherit the caller's mode.
        try{await streamCopy(source,destination,{mode:0o600},signal);}
        catch(error){await rm(destination,{force:true}).catch(()=>{});throw error;}
        stats.files++;stats.bytes+=info.size;
        config.storage.signedUrlKeys[index]=destination;
      }
    }
    if(withFunctions&&config.functions?.source)config.functions.source=await copySource(config.functions.source,cwd);
  }
  if(!withFunctions&&config.functions)config.functions=config.functions.clock===undefined?undefined:{clock:config.functions.clock};
  if(firebasePath)config.firebaseJson=await snapshotFirebase(firebaseInput,dirname(firebasePath));
  if(withFunctions&&options.functionsSource){config.functions??={};config.functions.source=await copySource(options.functionsSource,cwd);}
  const functionsConfigured=Boolean(hasFunctionsSource||graph.size||config.functions?.manifest||config.functions?.runner);
  const nodePaths=[];
  for(const entry of (functionsConfigured?options.env?.NODE_PATH??'':'').split(delimiter).filter(Boolean)){
    let original=resolve(cwd,entry);
    try{
      try{original=await checked(signal,()=>realpath(original));}catch(error){if(error.code==='ENOENT')continue;throw error;}
      let destination=graph.get(original);
      if(!destination){
        destination=join(baseline,`node-path-${sequence++}`,'node_modules');
        await captureTree(original,destination,nodePathExcludes.map(name=>join(original,name)),{treeKind:'NODE_PATH'});
      }
      nodePaths.push(destination);
    }catch(cause){
      throw Error(`Cannot snapshot NODE_PATH entry ${JSON.stringify(entry)} (copy root ${JSON.stringify(original)}): ${cause.message}. If this global package is unused, exclude its name with nodePathExcludes; if all global roots are unused, set env.NODE_PATH to an empty string`,{cause});
    }
  }
  config.daemon={...config.daemon,clockStart:options.clockStart??config.daemon?.clockStart??'2026-01-01T00:00:00Z',seed:options.seed??config.daemon?.seed??1,authProject:options.projectId??config.daemon?.authProject??'demo-test-world'};
  for(const service of ['firestore','http','storage','functions','eventarc','tasks','pubsub','database','hub','ui','logging',...(withHosting?['hosting']:[])])config.daemon[`${service}Port`]=0;
  config.functions={...config.functions,clock:{date:'virtual',timers:'real',tasks:'virtual',...config.functions?.clock,...options.clock}};
  await writeTracked(join(baseline,'fireemu.json'),JSON.stringify(config));
  let seed;
  if(options.import){seed=join(baseline,'seed');const importRoot=resolve(cwd,options.import);await withTreeProgress('import seed',importRoot,treeStats=>copyInputTree(importRoot,seed,{signal,dereference:true,directoryModes,stats,treeStats}));}
  await restoreDirectoryModes(directoryModes,signal);
  return {baseline,config,declaredServices,seed,nodePaths,relocationLinks,hostingRootsPath,functionsConfigured,functionsSkipped:!withFunctions,stats:reportStats(stats,started),totals:totalsOf(stats)};
}

function runCloneCommand(command,args,signal){
  return new Promise((resolve,reject)=>{
    if(signal?.aborted){reject(signal.reason??Object.assign(Error('The operation was aborted'),{name:'AbortError'}));return;}
    const child=spawn(command,args,{stdio:['ignore','ignore','ignore'],windowsHide:true});
    let settled=false,aborted=false,spawnError;
    const onAbort=()=>{
      aborted=true;
      try{child.kill('SIGTERM');}catch{}
    };
    signal?.addEventListener('abort',onAbort,{once:true});
    const finish=error=>{
      if(settled)return;
      settled=true;
      signal?.removeEventListener('abort',onAbort);
      if(error)reject(error);
      else resolve();
    };
    child.once('error',error=>{
      if(child.pid===undefined)finish(error);
      else spawnError=error;
    });
    child.once('close',(code,sig)=>{
      if(aborted||signal?.aborted)finish(signal?.reason??Object.assign(Error('The operation was aborted'),{name:'AbortError'}));
      else if(spawnError)finish(spawnError);
      else if(code===0&&!sig)finish(null);
      else finish(Error(`clone command exited ${code??sig}`));
    });
  });
}

async function probeLinuxReflink(source,destination,signal){
  const probeSource=join(source,'fireemu.json');
  const probeDest=`${destination}.reflink-probe`;
  try{
    checkSignal(signal);
    const info=await lstat(probeSource);
    if(!info.isFile()||info.size===0)return true;
    await copyFileAsync(probeSource,probeDest,fsConstants.COPYFILE_FICLONE_FORCE|fsConstants.COPYFILE_EXCL);
    await rm(probeDest,{force:true}).catch(()=>{});
    return true;
  }catch(error){
    await rm(probeDest,{force:true}).catch(()=>{});
    if(signal?.aborted)throw error;
    return false;
  }
}

// Clone the whole baseline with the platform tool. Returns false, leaving nothing behind, when the
// tool is unavailable, refuses (another volume, an unsupported file system) or is cancelled; the file
// by file copy that follows then stops on the same cancelled signal.
async function cloneTree(source,destination,signal,snapshot){
  if(!cloneSupport.tree||snapshot?.noTreeClone)return false;
  if(process.platform==='linux'&&cloneSupport.treeCommand==='/bin/cp'){
    try{
      if(!await probeLinuxReflink(source,destination,signal)){
        if(snapshot)snapshot.noTreeClone=true;
        return false;
      }
    }catch{
      return false;
    }
  }
  try{
    await runCloneCommand(cloneSupport.treeCommand,cloneSupport.treeArguments(source,destination),signal);
    return true;
  }catch(error){
    if(snapshot&&!signal?.aborted)snapshot.noTreeClone=true;
    await removeSnapshotTree(destination);
    return false;
  }
}

async function prepareGenerationInputs(snapshot,directory,signal,progress){
  const started=performance.now();
  const stats=createCopyStats();
  if(progress){
    progress.current=stats;
    progress.activeTree=undefined;
  }
  const inputs=join(directory,'inputs');
  const directoryModes=[];
  const cloned=await cloneTree(snapshot.baseline,inputs,signal,snapshot);
  if(cloned)Object.assign(stats,snapshot.totals);
  else await copyInputTree(snapshot.baseline,inputs,{signal,dereference:false,directoryModes,stats});
  // Rewritten files change the byte total by the difference from the baseline copy.
  const rewriteFile=async(path,text)=>{
    let before;
    try{before=(await checked(signal,()=>stat(path))).size;}catch(error){if(error.code!=='ENOENT')throw error;}
    await checked(signal,()=>writeFile(path,text,{mode:0o600}));
    if(before===undefined)stats.files++;
    stats.bytes+=Buffer.byteLength(text)-(before??0);
  };
  const rewrite=value=>typeof value==='string'&&value.startsWith(`${snapshot.baseline}${sep}`)?`${inputs}${value.slice(snapshot.baseline.length)}`:Array.isArray(value)?value.map(rewrite):value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([key,item])=>[key,rewrite(item)])):value;
  // Windows junctions are absolute; copying them verbatim would expose the baseline.
  for(const path of snapshot.relocationLinks??[]){
    checkSignal(signal);
    const child=join(inputs,path);
    const target=await checked(signal,()=>readlink(child));
    const relocated=rewrite(target);
    if(relocated!==target){
      const kind=(await checked(signal,()=>lstat(target))).isDirectory()?'dir':'file';
      await checked(signal,()=>unlink(child));
      await checked(signal,()=>symlink(relocated,child,process.platform==='win32'&&kind==='dir'?'junction':kind));
    }
  }
  const config=rewrite(snapshot.config);
  if(config.firebaseJson){const firebase=rewrite(JSON.parse(await checked(signal,()=>readFile(config.firebaseJson,'utf8'))));await rewriteFile(config.firebaseJson,JSON.stringify(firebase));}
  await rewriteFile(join(inputs,'fireemu.json'),JSON.stringify(config));
  await checked(signal,()=>mkdir(join(directory,'tmp'),{mode:0o700}));
  await restoreDirectoryModes(directoryModes,signal);
  return {configPath:join(inputs,'fireemu.json'),cwd:inputs,seed:snapshot.seed?rewrite(snapshot.seed):undefined,nodePath:(snapshot.nodePaths??[]).map(rewrite).join(delimiter),hostingRootsPath:rewrite(snapshot.hostingRootsPath),stats:reportStats(stats,started,cloned?'clone':undefined)};
}

export async function prepareGeneration(snapshot,directory,signal,progress){
  let owned=false;
  try{
    checkSignal(signal);
    await mkdir(directory,{mode:0o700});
    owned=true;
    checkSignal(signal);
    return await prepareGenerationInputs(snapshot,directory,signal,progress);
  }catch(error){if(owned)try{await removeSnapshotTree(directory);}catch(cleanupError){retainCleanupError(error,cleanupError);}throw error;}
}
