#!/bin/sh
# Keep the inode in place so every checkout and waiter locks the same file.
set -eu
if [ "${FEMU_PORT_LOCK_HELD:-}" = 1 ]; then
  exec "$@"
fi
# A fixed path: TMPDIR differs between GUI terminals, SSH and launchd, which would split the lock.
exec 9>>"${FEMU_PORT_LOCK_FILE:-/tmp/fireemu-fstar-port.lock}"
if [ "$(uname -s)" = Darwin ]; then
  if ! lockf -s -t 0 9; then
    echo "Waiting for another port-intensive check to finish." >&2
    # lockf(1) spins on a descriptor and burns a core. flock(2) takes the same lock asleep, and fd 9 keeps it.
    python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX)' 9>&9
  fi
else
  if ! flock -n 9; then
    echo "Waiting for another port-intensive check to finish." >&2
    flock 9
  fi
fi
export FEMU_PORT_LOCK_HELD=1
# Forward both streams live. Keep only enough context to detect split diagnostics.
exec python3 -B -c '
import os, selectors, signal, subprocess, sys
# The lock lives on fd 9 of this process only; children must not inherit it, or a stray server would hold it.
child = subprocess.Popen(sys.argv[1:], stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
def forward(signum, _frame):
    child.send_signal(signum)
for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(signum, forward)
streams = selectors.DefaultSelector()
streams.register(child.stdout, selectors.EVENT_READ, sys.stdout.buffer)
streams.register(child.stderr, selectors.EVENT_READ, sys.stderr.buffer)
tails = {}
exhausted = False
while streams.get_map():
    for key, _ in streams.select():
        chunk = os.read(key.fd, 65536)
        if not chunk:
            streams.unregister(key.fd)
            continue
        key.data.write(chunk)
        key.data.flush()
        data = tails.get(key.fd, b"") + chunk
        exhausted |= b"EADDRNOTAVAIL" in data or b"Errno 49]" in data or b"Errno 99]" in data
        tails[key.fd] = data[-16:]
status = child.wait()
if status and exhausted:
    print("Ephemeral ports may be exhausted (EADDRNOTAVAIL). Check for concurrent port-intensive tests.", file=sys.stderr)
sys.exit(status if status >= 0 else 128 - status)
' "$@"
