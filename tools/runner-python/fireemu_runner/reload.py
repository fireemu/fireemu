"""Supervise immutable Python source generations while keeping the daemon's IPC descriptors."""

import hashlib
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time


def capture(source, destination=None):
    """Hash logical paths and contents, expanding aliases separately and rejecting cycles."""
    digest = hashlib.sha256()
    entries = 0
    remaining = 256 * 1024 * 1024

    def visit(root, ancestors):
        nonlocal entries, remaining
        if len(ancestors) > 128:
            raise ValueError("Functions source trees may be at most 128 directories deep")
        identity = root.resolve(strict=True)
        if identity in ancestors:
            raise ValueError(f"{root}: source directory link creates a cycle")
        paths = []
        for path in root.iterdir():
            entries += 1
            if entries > 100000:
                raise ValueError("Functions source trees may contain at most 100000 entries")
            paths.append(path)
        for path in sorted(paths):
            if path.name in {".git", "node_modules", "__pycache__"} or path.suffix in {".pyc", ".pyo"}:
                continue
            if root == source and path.name == "venv":
                continue
            relative = path.relative_to(source)
            target = destination / relative if destination else None
            info = path.stat()
            digest.update(os.fsencode(relative) + b"\0")
            if stat.S_ISDIR(info.st_mode):
                digest.update(b"D")
                if target:
                    target.mkdir()
                visit(path, ancestors | {identity})
            elif stat.S_ISREG(info.st_mode):
                content = hashlib.sha256()
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as reader:
                    opened = os.fstat(reader.fileno())
                    if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                        raise ValueError(f"{path}: source changed during capture")
                    writer = target.open("xb") if target else None
                    try:
                        while chunk := reader.read(131072):
                            remaining -= len(chunk)
                            if remaining < 0:
                                raise ValueError("Functions source exceeds 256 MiB")
                            content.update(chunk)
                            if writer:
                                writer.write(chunk)
                    finally:
                        if writer:
                            writer.close()
                digest.update(b"F" + content.digest())
            elif path.is_symlink():
                raise ValueError(f"{path}: unsupported link target")

    visit(source, set())
    if destination:
        (destination / "venv").symlink_to((source / "venv").resolve(strict=True))
    return digest.digest(), max(0.5, entries / 20000, (256 * 1024 * 1024 - remaining) / (64 * 1024 * 1024))


def ready():
    """Only the selected worker may read daemon frames or announce its HTTP port."""
    fd = os.environ.pop("FIREEMU_PYTHON_READY_FD", None)
    if fd is not None:
        with socket.socket(fileno=int(fd)) as channel:
            channel.sendall(b"R")
            if channel.recv(1) != b"G":
                raise RuntimeError("Python generation discarded")


def stop(worker):
    if worker.poll() is None:
        worker.terminate()
        try:
            worker.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()


def supervise(args):
    index = args.index("--source") + 1
    source = Path(args[index]).resolve(strict=True)
    active = None
    snapshot = None
    previous = None

    def shutdown(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    try:
        while active is None or active.poll() is None:
            delay = 0.5
            try:
                stamp, delay = capture(source)
                if stamp != previous:
                    candidate = tempfile.TemporaryDirectory(prefix="fireemu-python-")
                    try:
                        root = Path(candidate.name).resolve()
                        if capture(source, root)[0] != stamp:
                            raise ValueError("Python source changed during snapshot")
                        command = args.copy()
                        command[index] = str(root)
                        parent, child = socket.socketpair()
                        with parent, child:
                            env = dict(os.environ, FIREEMU_PYTHON_READY_FD=str(child.fileno()),
                                       FIREEMU_ORIGINAL_SOURCE=str(source), FIREEMU_SNAPSHOT_SOURCE=str(root),
                                       PYTHONPATH=str(root))
                            worker = subprocess.Popen([sys.executable, sys.argv[0], *command], cwd=root,
                                                      env=env, pass_fds=(child.fileno(),))
                            child.close()
                            try:
                                parent.settimeout(15)
                                if parent.recv(1) != b"R":
                                    previous = stamp
                                    raise ValueError("Python worker failed discovery")
                                if capture(source)[0] != stamp:
                                    raise ValueError("Python source changed during discovery")
                                if active:
                                    stop(active)
                                    snapshot.cleanup()
                                parent.sendall(b"G")
                                active, snapshot, previous = worker, candidate, stamp
                            finally:
                                if active is not worker:
                                    stop(worker)
                    finally:
                        if snapshot is not candidate:
                            candidate.cleanup()
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"[functions] {exc}", file=sys.stderr)
                if active is None:
                    return 1
            time.sleep(delay)
        return active.returncode
    finally:
        if active:
            stop(active)
            snapshot.cleanup()
