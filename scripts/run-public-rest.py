#!/usr/bin/env python3
"""Run the public-REST comparisons queued on stdin, several at a time.

The queue is NUL-terminated fields: for each comparison an invocation ID, the number of arguments and the arguments,
and at the end the single field `end`, without which the queue is refused as truncated.

Each comparison gets its own TMPDIR, because a daemon publishes $TMPDIR/hub-<project>.json. The ones in EXCLUSIVE bind
or expect a product's default port, so they run alone after the others. FEMU_PUBLIC_REST_JOBS sets the concurrency
(default 6; 1 keeps the queue's order). A closed connection holds its local port for 30 s on macOS, which has 16,384
of them, so no comparison starts while the system has more than SOCKETS_HELD TCP control blocks (a closed loopback
connection leaves two; netstat does not list them). The output of a comparison is printed whole when it ends, followed by
`[public-rest] ok ID`. After a failure nothing more is started, and the exit status is 1.
"""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

EXCLUSIVE = {
    "daemon_hub.py", "daemon_logging.py", "daemon_ui_port.py", "firebase_listener_ports.py",
    "functions_storage_endpoint.py", "listener_selection.py", "storage_config_port.py", "storage_declared_bucket.py",
}
SOCKETS_HELD = 8000


def sockets_held():
    if sys.platform != "darwin":
        return 0
    return int(subprocess.check_output(["sysctl", "-n", "net.inet.tcp.pcbcount"]))


def read_queue(data):
    fields = data.split(b"\0")
    if fields[-2:] != [b"end", b""]:
        sys.exit("run-public-rest: truncated queue")
    fields = fields[:-2]
    jobs, at = [], 0
    while at < len(fields):
        count = int(fields[at + 1])
        command = [os.fsdecode(field) for field in fields[at + 2:at + 2 + count]]
        if not command or len(command) != count:
            sys.exit("run-public-rest: malformed queue")
        jobs.append((os.fsdecode(fields[at]), command))
        at += 2 + count
    names = [name for name, _ in jobs]
    if not jobs or len(set(names)) != len(names):
        sys.exit("run-public-rest: empty queue or repeated ID")
    return jobs


class Pool:
    def __init__(self, scratch):
        self.scratch, self.active, self.times, self.failed = scratch, {}, [], []
        self.most_held, self.waited = 0, 0.0

    def start(self, name, command):
        home = Path(tempfile.mkdtemp(prefix="t.", dir=self.scratch))
        log = (home / "output").open("x+b")
        (home / "tmp").mkdir()
        env = {**os.environ, "TMPDIR": str(home / "tmp")}
        process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        self.active[process.pid] = (name, process, log, time.monotonic())

    def reap(self):
        while True:
            for pid, (name, process, log, started) in self.active.items():
                if process.poll() is None:
                    continue
                del self.active[pid]
                self.times.append((time.monotonic() - started, name))
                log.seek(0)
                sys.stdout.buffer.write(log.read())
                log.close()
                if process.returncode:
                    self.failed.append(name)
                    print(f"[public-rest] FAILED {name} (exit {process.returncode})", flush=True)
                else:
                    print(f"[public-rest] ok {name}", flush=True)
                return
            time.sleep(0.02)

    def wait_for_ports(self):
        started = time.monotonic()
        while True:
            held = sockets_held()
            self.most_held = max(self.most_held, held)
            if held <= SOCKETS_HELD:
                break
            time.sleep(0.5)
        self.waited += time.monotonic() - started

    def run(self, jobs, limit):
        for name, command in jobs:
            while len(self.active) >= limit:
                self.reap()
            if self.failed:
                break
            self.wait_for_ports()
            self.start(name, command)
        while self.active:
            self.reap()

    def stop(self):
        for signum in (signal.SIGTERM, signal.SIGKILL):
            for pid in self.active:
                try:
                    os.killpg(pid, signum)
                except (ProcessLookupError, PermissionError):
                    pass
            if self.active and signum == signal.SIGTERM:
                time.sleep(1)


def main():
    jobs = read_queue(sys.stdin.buffer.read())
    limit = int(os.environ.get("FEMU_PUBLIC_REST_JOBS") or 6)
    if limit < 1:
        sys.exit("run-public-rest: FEMU_PUBLIC_REST_JOBS must be positive")
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, lambda number, _frame: sys.exit(128 + number))
    # Directly under /tmp: macOS limits a Unix socket path to 103 bytes. The logs stay there for a later look.
    scratch = tempfile.mkdtemp(prefix="fpr.", dir="/tmp")
    pool, started = Pool(scratch), time.monotonic()
    try:
        if limit == 1:
            pool.run(jobs, 1)
        else:
            pool.run([job for job in jobs if job[0] not in EXCLUSIVE], limit)
            if not pool.failed:
                pool.run([job for job in jobs if job[0] in EXCLUSIVE], 1)
    finally:
        pool.stop()
    slowest = ", ".join(f"{name} {seconds:.0f}s" for seconds, name in sorted(pool.times, reverse=True)[:8])
    print(f"public-rest: {len(pool.times)} comparisons, {limit} at a time, {time.monotonic() - started:.0f}s "
          f"(slowest: {slowest}; at most {pool.most_held} sockets held at a start, {pool.waited:.0f}s waiting for fewer; logs: {scratch})")
    if pool.failed:
        print("run-public-rest: failed: " + " ".join(pool.failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
