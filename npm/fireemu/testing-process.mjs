// Unix command group owner. The application runs in a separate process, so its code
// cannot block this native lifecycle loop or consume the parent's lifetime pipe.
import { spawn, spawnSync } from 'node:child_process';

const [command, ...args] = process.argv.slice(2);
const windows = process.platform === 'win32';
let stopping = false;
let child;
function retire() {
  if (stopping) return;
  stopping = true;
  if (windows) {
    if (child?.pid && child.exitCode == null && child.signalCode == null) {
      try { spawnSync('taskkill', ['/T', '/F', '/PID', String(child.pid)], { stdio: 'ignore' }); } catch {}
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill(); } catch {}
      }
    }
    process.exit(0);
  }
  // This process remains the group's leader until escalation, preventing ID reuse.
  try { process.kill(-process.pid, 'SIGTERM'); } catch {}
  setTimeout(() => {
    try { process.kill(-process.pid, 'SIGKILL'); } catch { process.exit(1); }
  }, 100);
}
process.on('SIGTERM', retire);
process.on('SIGINT', retire);
process.stdin.on('end', retire);
process.stdin.on('error', retire);
process.stdin.resume();
child = spawn(command, args, {stdio:['ignore','inherit','inherit']});
function finish(result) {
  if (process.connected) process.send(result, retire);
  else retire();
}
child.once('error', error => finish({type:'command-exit',error:error.message}));
child.once('exit', (code, signal) => finish({type:'command-exit',code,signal}));
