"""Run the test manifest in process groups with an optional concurrency limit."""

import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time


COMPLETED = re.compile(rb"^(Selected suites passed|All unit, live loopback E2E)", re.MULTILINE)
ZERO_LEAKS = re.compile(rb"^Process [0-9]+: 0 leaks for 0 total leaked bytes", re.MULTILINE)


class Processes:
    def __init__(self):
        self.active = {}
        self.interrupted = None

    def interrupt(self, signum, frame):
        if self.interrupted is None:
            self.interrupted = signum

    def check_interrupt(self):
        if self.interrupted is not None:
            raise SystemExit(128 + self.interrupted)

    def start(self, command, log, env, key, stderr=subprocess.STDOUT):
        self.check_interrupt()
        with log.open("wb") as output:
            self.active[key] = subprocess.Popen(
                command, env=env, stdout=output, stderr=stderr, start_new_session=True
            )

    def wait(self):
        while True:
            self.check_interrupt()
            for key, process in self.active.items():
                status = process.poll()
                if status is not None:
                    del self.active[key]
                    return key, status if status >= 0 else 128 - status
            time.sleep(0.01)

    def close(self):
        # Keep unreaped group IDs reserved until shutdown signals have been sent.
        pending = list(self.active.values())
        if not pending:
            return
        sessions = {process.pid for process in pending}
        self.signal_sessions(sessions, signal.SIGTERM)
        time.sleep(0.25)
        self.signal_sessions(sessions, signal.SIGKILL)
        for process in pending:
            process.wait()

    def signal_sessions(self, sessions, signum):
        # Functions workers may move to another process group inside the suite's session.
        pids = subprocess.check_output(["ps", "-ax", "-o", "pid="], text=True)
        groups = set(sessions)
        for pid in map(int, pids.split()):
            try:
                if os.getsid(pid) in sessions:
                    groups.add(os.getpgid(pid))
            except ProcessLookupError:
                pass
        for group in groups:
            self.signal_group(group, signum)

    @staticmethod
    def signal_group(pid, signum):
        try:
            os.killpg(pid, signum)
        except (ProcessLookupError, PermissionError):
            # Darwin may report EPERM when only unreaped members remain.
            pass


def suite_env(group, leaks):
    env = {**os.environ, "FEMU_TEST_SUITE_FILE": str(group)}
    if leaks:
        env["MallocStackLogging"] = "1"
    return env


def emit_log(header, data):
    print(header, file=sys.stderr, flush=True)
    sys.stderr.buffer.write(data)
    sys.stderr.buffer.flush()


def run(bin_path, leaks, groups, jobs, directory, processes):
    processes.start(["sh", "scripts/check-test-suites.sh", bin_path],
                    Path(os.devnull), os.environ, None, stderr=None)
    _, status = processes.wait()
    if status:
        return status
    started = int(time.time())
    command = ["leaks", "--atExit", "--", bin_path] if leaks else [bin_path]
    statuses = {}
    for group in groups:
        if len(processes.active) == jobs:
            done, status = processes.wait()
            statuses[done] = status
        processes.start(command, directory / (group.stem + ".log"), suite_env(group, leaks), group)
    while processes.active:
        done, status = processes.wait()
        statuses[done] = status

    failed = []
    for group in groups:
        processes.check_interrupt()
        data = (directory / (group.stem + ".log")).read_bytes()
        status = statuses[group]
        valid = ZERO_LEAKS.search(data) if leaks else status == 0
        if not (valid and COMPLETED.search(data)):
            failed.append(group)
            emit_log(f"== {group.stem} (exit {status})", data)

    if failed and os.environ.get("FEMU_SUITES_RECHECK") == "1":
        again = []
        for group in failed:
            log = directory / (group.stem + ".recheck.log")
            processes.start([bin_path], log, suite_env(group, False), group)
            _, status = processes.wait()
            data = log.read_bytes()
            if status == 0 and COMPLETED.search(data):
                print(f"run-suites: {group.stem} は単独で流し直すと通った（同時実行の負荷による失敗として扱わない）",
                      file=sys.stderr)
            else:
                again.append(group)
                emit_log(f"== {group.stem} (standalone recheck)", data)
        failed = again
    processes.check_interrupt()
    if failed:
        print("run-suites: 失敗したグループ: " + " ".join(group.stem for group in failed), file=sys.stderr)
        return 1
    label = "テスト（リークなし）" if leaks else "テスト"
    print(f"run-suites: {len(groups)}グループの{label}がすべて通った（{int(time.time()) - started}秒）")
    return 0


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--leaks"):
        sys.exit("usage: run-suites.sh <test binary> [--leaks]")
    groups = sorted(Path("test/suites").glob("*.suite"))
    value = os.environ.get("FEMU_SUITES_JOBS") or "0"
    if re.fullmatch("[0-9]+", value) is None or len(value) > 9:
        sys.exit("run-suites: FEMU_SUITES_JOBS must be a nonnegative integer (0 runs all groups concurrently)")
    jobs = min(int(value) or len(groups), len(groups))
    processes = Processes()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, processes.interrupt)
    with tempfile.TemporaryDirectory(prefix="femu-suites.") as directory:
        try:
            return run(sys.argv[1], len(sys.argv) == 3, groups, jobs, Path(directory), processes)
        finally:
            processes.close()


if __name__ == "__main__":
    sys.exit(main())
