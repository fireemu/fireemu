#!/usr/bin/env python3
"""Serialize conformance suites and their managed fixed-port resources."""

import contextlib
import fcntl
import math
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import time


LOCK_ENV = "FEMU_CONFORMANCE_ACTIVE_LOCK"
GENERATION_ENV = "FEMU_CONFORMANCE_GENERATION"


class LockError(RuntimeError):
    pass


def lock_path():
    supplied = os.environ.get("FEMU_CONFORMANCE_LOCK", "/tmp/femu-conformance.lock")
    if not supplied:
        raise LockError("FEMU_CONFORMANCE_LOCK must name a stable file")
    path = Path(supplied)
    return path.parent.resolve() / path.name


def deadline():
    seconds = float(os.environ.get("FEMU_CONFORMANCE_WAIT_SECONDS", "1800"))
    if not math.isfinite(seconds) or seconds < 0:
        raise LockError("FEMU_CONFORMANCE_WAIT_SECONDS must be a finite nonnegative number")
    return time.monotonic() + seconds


def acquire(fd, mode, until, path):
    while True:
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = until - time.monotonic()
            if remaining <= 0:
                raise LockError(f"timed out waiting for {path}") from None
            time.sleep(min(.05, remaining))


@contextlib.contextmanager
def lock_file(path, create=True):
    # A persistent inode keeps current waiters and the next opener in one lock domain.
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | (os.O_CREAT if create else 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise LockError(f"expected a private, user-owned lock file at {path}")
        yield fd
    finally:
        os.close(fd)


def lease_path(path):
    return path.with_name(path.name + ".leases")


def publish_generation(path, until):
    with lock_file(lease_path(path)) as fd:
        acquire(fd, fcntl.LOCK_EX, until, lease_path(path))
        generation = secrets.token_hex(16)
        os.ftruncate(fd, 0)
        if os.pwrite(fd, generation.encode(), 0) != len(generation):
            raise LockError("could not publish the conformance generation")
        return generation


@contextlib.contextmanager
def worker_lease():
    path = os.environ.get(LOCK_ENV)
    generation = os.environ.get(GENERATION_ENV)
    if path is None and generation is None:
        yield None
        return
    if not path or not generation:
        raise LockError("incomplete conformance lease")
    path = lease_path(Path(path))
    with lock_file(path, create=False) as fd:
        acquire(fd, fcntl.LOCK_SH, deadline(), path)
        if os.pread(fd, 64, 0) != generation.encode():
            raise LockError("the conformance generation has ended")
        yield fd


def wait_for_suite(process):
    interrupted = None
    started = None

    def forward(number, _frame):
        nonlocal interrupted, started
        if interrupted is None:
            interrupted, started = number, time.monotonic()
            if process.poll() is None:
                try:
                    os.killpg(process.pid, number)
                except ProcessLookupError:
                    pass

    former = {number: signal.signal(number, forward) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        while True:
            try:
                status = process.wait(timeout=.2)
                break
            except subprocess.TimeoutExpired:
                if started is not None and time.monotonic() - started >= 5 and process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        if interrupted is not None:
            return 128 + interrupted
        return status if status >= 0 else 128 - status
    finally:
        for number, handler in former.items():
            signal.signal(number, handler)


def run(command):
    path = lock_path()
    if path.is_dir():
        raise LockError(f"legacy lock directory at {path}; stop old launchers before --migrate-lock")
    until = deadline()
    with lock_file(path) as fd:
        acquire(fd, fcntl.LOCK_EX, until, path)
        generation = publish_generation(path, until)
        env = os.environ | {LOCK_ENV: str(path), GENERATION_ENV: generation}
        # Keep the suite's open-file description alive if its launcher is killed.
        suite = subprocess.Popen(command, env=env, pass_fds=(fd,), start_new_session=True)
        return wait_for_suite(suite)


def migrate():
    path = lock_path()
    with lock_file(lease_path(path)) as fd:
        acquire(fd, fcntl.LOCK_EX, deadline(), lease_path(path))
        if path.is_symlink():
            raise LockError(f"refusing to migrate symbolic link {path}")
        if path.is_dir():
            entries = list(path.iterdir())
            if entries and (entries != [path / "pid"] or entries[0].is_symlink() or not entries[0].is_file()):
                raise LockError(f"unexpected content in legacy lock directory {path}")
            if entries:
                text = entries[0].read_text().strip()
                if text:
                    if not text.isascii() or not text.isdecimal() or int(text) <= 0:
                        raise LockError(f"invalid PID in legacy lock directory {path}")
                    try:
                        os.kill(int(text), 0)
                    except ProcessLookupError:
                        pass
                    else:
                        raise LockError(f"legacy lock holder PID {text} is alive")
            archive = path.with_name(path.name + ".legacy." + secrets.token_hex(8))
            path.rename(archive)
            print(f"Archived legacy conformance lock at {archive}")
        with lock_file(path):
            pass
    return 0


def main(args):
    if args == ["--migrate-lock"]:
        return migrate()
    if len(args) > 1 and args[0] == "--":
        return run(args[1:])
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (LockError, OSError, ValueError, OverflowError) as error:
        print(f"run-check: {error}", file=sys.stderr)
        sys.exit(1)
