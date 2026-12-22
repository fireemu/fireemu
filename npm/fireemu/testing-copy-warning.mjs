// Points at a faster functionsSnapshotMode when copying the Functions inputs was expensive.

// Internal: tests replace the limits and rearm the warning. A process prints it at most once.
export const copyWarning={maxFiles:5000,maxBytes:100*1024*1024,maxMs:2000,shown:false};

export function formatSnapshotBytes(bytes){
  if(bytes<1024)return `${bytes} B`;
  if(bytes<1024*1024)return `${(bytes/1024).toFixed(1)} KiB`;
  if(bytes<1024*1024*1024)return `${(bytes/(1024*1024)).toFixed(1)} MiB`;
  return `${(bytes/(1024*1024*1024)).toFixed(2)} GiB`;
}

/**
 * The warning for the copied `trees` of an initial snapshot, or undefined when the copy was cheap.
 * Only trees copied for Functions count: no snapshot mode changes the cost of the others.
 */
export function functionsCopyWarning(mode,trees){
  if(mode!=='copy')return undefined;
  const total={files:0,bytes:0,ms:0};
  let dependencies=false;
  for(const tree of trees){
    if(!tree.forFunctions)continue;
    total.files+=tree.files;
    total.bytes+=tree.bytes;
    total.ms+=tree.elapsedMs;
    dependencies||=tree.symlinkable;
  }
  if(total.files<=copyWarning.maxFiles&&total.bytes<=copyWarning.maxBytes&&total.ms<=copyWarning.maxMs)return undefined;
  const cost=`fireemu: functionsSnapshotMode "copy" copied ${total.files} files (${formatSnapshotBytes(total.bytes)}) in ${(total.ms/1000).toFixed(1)}s`;
  // Linking dependencies helps only when dependency directories were copied.
  return dependencies
    ?`${cost}; set functionsSnapshotMode: "symlink-deps" for faster world creation in monorepos.`
    :`${cost}; none of it is a dependency directory, so remove unused files from the Functions source or set functionsSnapshotMode: "in-place".`;
}

export function warnFunctionsCopy(mode,trees){
  if(copyWarning.shown)return;
  const message=functionsCopyWarning(mode,trees);
  if(!message)return;
  copyWarning.shown=true;
  process.stderr.write(`${message}\n`);
}
