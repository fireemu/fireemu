#!/usr/bin/env python3
"""Move completed proof evidence between local worktrees."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import uuid

STAMP = re.compile(r"proof_[A-Za-z0-9_]+@[a-f0-9]{64}\.ok")
SUCCESS = re.compile(rb"\*\* 0 of [1-9][0-9]* failed(?: \([0-9]+ iterations?\))?\n")
MANIFEST = "seed-manifest.json"
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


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


def fingerprint(cbmc, preprocessor, solver):
    tools = [cbmc, preprocessor]
    tools.extend(path for name in ("cc", "gcc", "clang", "sh") if (path := shutil.which(name)))
    if solver:
        tools.append(solver)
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


def record(directory, identity):
    stamps = {}
    for name in sorted(os.listdir(directory)):
        if STAMP.fullmatch(name):
            data = read_regular(directory, name, 1024)
            if data is not None and SUCCESS.fullmatch(data):
                stamps[name] = digest(data)
    publish(directory, MANIFEST, json.dumps({"environment": identity, "stamps": stamps}).encode(), replace=True)


def seed(source, destination, identity):
    origin, target = os.fstat(source), os.fstat(destination)
    if (origin.st_dev, origin.st_ino) == (target.st_dev, target.st_ino):
        raise ValueError("source and destination are the same cache")
    if any(name.startswith("run.") for name in os.listdir(source)):
        raise ValueError("source verifier is still active")
    data = read_regular(source, MANIFEST, 1024 * 1024)
    if data is None:
        raise ValueError("source has no regular completion manifest")
    manifest = json.loads(data)
    if manifest["environment"] != identity:
        raise ValueError("source verification environment differs")
    copied = preserved = skipped = 0
    for name, expected in manifest["stamps"].items():
        if not STAMP.fullmatch(name):
            skipped += 1
            continue
        proof = read_regular(source, name, 1024)
        if proof is None or not SUCCESS.fullmatch(proof) or digest(proof) != expected:
            skipped += 1
        elif publish(destination, name, proof):
            copied += 1
        else:
            preserved += 1
    print(f"[cbmc] cache seed: {copied} copied, {preserved} existing, {skipped} invalid")


def main():
    action, *args = sys.argv[1:]
    if action == "fingerprint":
        print(fingerprint(*args))
        return
    identity, *source = args
    with cache_dir(Path.cwd()) as destination:
        if action == "record":
            record(destination, identity)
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
