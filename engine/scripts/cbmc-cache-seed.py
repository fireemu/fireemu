#!/usr/bin/env python3
"""Move completed proof evidence between local worktrees."""

from contextlib import contextmanager
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import uuid

STAMP = re.compile(r"(?:proof_[A-Za-z0-9_]+|main)@[a-f0-9]{64}\.ok")
SUCCESS = re.compile(rb"\*\* 0 of [1-9][0-9]* failed(?: \([0-9]+ iterations?\))?\n")
# tmc names the proof. HIT: the same tmc proved the same input earlier.
TMC_SUCCESS = re.compile(rb"(?:PASS|HIT) ([A-Za-z0-9_]+) \(bounded, unwind=[0-9]+\)\n")
OWNER = "owner"
HELD = b"held\n"
MANIFEST = "seed-manifest.json"
ATTEMPT = "seed-attempt"
RECORDED = "seed-recorded"
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def succeeded(name, data):
    """Whether a stamp's text reports success, for the proof in the stamp's name when the text names one."""
    if SUCCESS.fullmatch(data):
        return True
    match = TMC_SUCCESS.fullmatch(data)
    return match is not None and match[1].decode() == name.split("@", 1)[0]


def digest(data):
    return sha256(data).hexdigest()


def executable_identity(name):
    resolved = shutil.which(name) if name else None
    if resolved is None:
        raise ValueError(f"executable unavailable: {name}")
    path = Path(resolved).resolve(strict=True)
    if not path.is_file():
        raise ValueError(f"not an executable file: {resolved}")
    with path.open("rb") as stream:
        return [str(path), hashlib_file(stream)]


def hashlib_file(stream):
    value = sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        value.update(block)
    return value.hexdigest()


def fingerprint(cbmc, preprocessor, solver, checker=""):
    tools = [cbmc, preprocessor]
    tools.extend(path for name in ("cc", "gcc", "clang", "sh") if (path := shutil.which(name)))
    tools.extend(path for path in (solver, checker) if path)
    sdk = []
    if sys.platform == "darwin" and (xcrun := shutil.which("xcrun")):
        for flags in (["--show-sdk-path"], ["--show-sdk-version"], ["--find", "clang"]):
            sdk.append(subprocess.check_output([xcrun, *flags], text=True).strip())
        tools.append(sdk[-1])
    # Keep compiler selection, include search, locale, deployment targets and loader overrides in the key.
    settings = ("PATH", "SDKROOT", "DEVELOPER_DIR", "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH",
                "OBJC_INCLUDE_PATH", "COMPILER_PATH", "LIBRARY_PATH", "GCC_EXEC_PREFIX", "CCC_OVERRIDE_OPTIONS",
                "MACOSX_DEPLOYMENT_TARGET", "IPHONEOS_DEPLOYMENT_TARGET", "SOURCE_DATE_EPOCH", "LANG", "LANGUAGE")
    environ = {key: value for key, value in os.environ.items()
               if key in settings or key.startswith(("LC_", "DYLD_", "LD_", "CBMC_"))}
    evidence = {
        "host": list(os.uname()),
        "tools": [executable_identity(path) for path in sorted(set(tools))],
        "sdk": sdk,
        "environment": environ,
        "helper": digest(Path(__file__).read_bytes()),
    }
    return digest(json.dumps(evidence, sort_keys=True).encode())


@contextmanager
def cache_dir(worktree):
    root = os.open(worktree, DIRECTORY)
    try:
        build = os.open("build", DIRECTORY, dir_fd=root)
        try:
            cache = os.open("cbmc-cache", DIRECTORY, dir_fd=build)
            try:
                yield cache
            finally:
                os.close(cache)
        finally:
            os.close(build)
    finally:
        os.close(root)


def read_regular(directory, name, limit):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                return None
            data = stream.read(limit + 1)
            return data if len(data) <= limit else None
    except OSError:
        return None


def publish(directory, name, data, replace=False):
    temporary = ".seed-" + uuid.uuid4().hex
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        if replace:
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
            return True
        try:
            os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
            return True
        except FileExistsError:
            return False
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


@contextmanager
def state_lock(directory, *, shared=False):
    access = os.O_RDONLY if shared else os.O_RDWR | os.O_CREAT
    fd = os.open(".seed-state-lock", access | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("cache state lock is not a regular file")
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def hold(descriptor):
    """Lock the owner file open at this descriptor. The verifier's children inherit it, so the lock outlives a killed
    verifier for as long as any of its proofs still runs."""
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.write(descriptor, HELD)


def abandoned(directory, name):
    """Whether every process of the verifier that made this run directory is gone, as after a crash."""
    try:
        run = os.open(name, DIRECTORY, dir_fd=directory)
    except OSError:
        return False
    try:
        fd = os.open(OWNER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=run)
    except OSError:
        return False
    finally:
        os.close(run)
    try:
        # Without the text the verifier may be between making the file and locking it.
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.read(fd, len(HELD) + 1) != HELD:
            return False
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def has_run(directory, except_run=None):
    return any(name.startswith("run.") and name != except_run and not abandoned(directory, name)
               for name in os.listdir(directory))


def last_manifest(directory):
    data = read_regular(directory, MANIFEST, 1024 * 1024)
    if data is None:
        return None
    try:
        manifest = json.loads(data)
    except ValueError:
        return None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("stamps"), dict):
        return None
    return manifest


def manifest_at(directory, attempt):
    manifest = last_manifest(directory)
    if manifest is None or attempt is None:
        return None
    return manifest if manifest.get("attempt") == attempt.decode("ascii", errors="replace") else None


def list_recorded(directory):
    """List the stamps that the last completed attempt recorded and nobody changed. False without such an attempt."""
    manifest = last_manifest(directory)
    if manifest is None:
        return False
    names = []
    for name, expected in sorted(manifest["stamps"].items()):
        data = read_regular(directory, name, 1024) if STAMP.fullmatch(name) else None
        if data is not None and succeeded(name, data) and digest(data) == expected:
            names.append(name + "\n")
    publish(directory, RECORDED, "".join(names).encode(), replace=True)
    return True


def begin(directory, own_run):
    with state_lock(directory):
        previous = read_regular(directory, ATTEMPT, 128)
        had_manifest = MANIFEST in os.listdir(directory)
        stale = (previous is not None or had_manifest) and manifest_at(directory, previous) is None
        # 0: every stamp counts. 1: none does. 2: the latest attempt was interrupted, so only the stamps in RECORDED
        # count. A stamp's name keys the tools, the flags and the whole translation unit, so what a completed attempt
        # recorded stays proved; an interrupted one never confirmed that its tools stayed the same until its end.
        if has_run(directory, own_run):
            state = 1
        elif not stale:
            state = 0
        else:
            state = 2 if list_recorded(directory) else 1
        attempt = uuid.uuid4().hex
        publish(directory, ATTEMPT, attempt.encode(), replace=True)
    print(attempt, state)


def record(directory, identity, attempt, own_run):
    with state_lock(directory):
        if read_regular(directory, ATTEMPT, 128) != attempt.encode() or has_run(directory, own_run):
            raise ValueError("attempt superseded or another verifier is active")
        stamps = {}
        for name in sorted(os.listdir(directory)):
            if STAMP.fullmatch(name):
                data = read_regular(directory, name, 1024)
                if data is not None and succeeded(name, data):
                    stamps[name] = digest(data)
        manifest = {"attempt": attempt, "environment": identity, "stamps": stamps}
        publish(directory, MANIFEST, json.dumps(manifest).encode(), replace=True)


def seed(source, destination, identity):
    origin, target = os.fstat(source), os.fstat(destination)
    if (origin.st_dev, origin.st_ino) == (target.st_dev, target.st_ino):
        raise ValueError("source and destination are the same cache")
    if has_run(source):
        raise ValueError("source verifier is still active")
    attempt = read_regular(source, ATTEMPT, 128)
    manifest = manifest_at(source, attempt)
    if manifest is None:
        raise ValueError("source has no completion manifest for its latest attempt")
    if manifest["environment"] != identity:
        raise ValueError("source verification environment differs")
    verified = {}
    skipped = 0
    for name, expected in manifest["stamps"].items():
        if not STAMP.fullmatch(name):
            skipped += 1
            continue
        proof = read_regular(source, name, 1024)
        if proof is None or not succeeded(name, proof) or digest(proof) != expected:
            skipped += 1
        else:
            verified[name] = proof
    # The final check and destination publication must precede any later source begin.
    with state_lock(source, shared=True):
        if read_regular(source, ATTEMPT, 128) != attempt or has_run(source):
            raise ValueError("source verification changed during import")
        copied = sum(publish(destination, name, proof) for name, proof in verified.items())
    print(f"[cbmc] cache seed: {copied} copied, {len(verified) - copied} existing, {skipped} invalid")


def main():
    action, *args = sys.argv[1:]
    if action == "fingerprint":
        print(fingerprint(*args))
        return
    if action == "hold":
        hold(int(args[0]))
        return
    identity, *source = args
    with cache_dir(Path.cwd()) as destination:
        if action == "begin":
            begin(destination, identity)
        elif action == "record":
            record(destination, identity, *source)
        elif action == "seed":
            with cache_dir(Path(source[0]).resolve(strict=True)) as previous:
                seed(previous, destination, identity)
        else:
            raise ValueError(f"unknown action: {action}")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"[cbmc] cache seed: {exc}", file=sys.stderr)
        sys.exit(1)
