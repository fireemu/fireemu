"""Reuse successful PICT checks for the supported local macOS toolchain."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tempfile


LAUNCHER = Path("scripts/verify-pict.sh")
CHECKER_SHA256 = "c964f042e33503be1fc15b1cc45c31dfbe699cb3333413462ea32f3c1113765b"
CACHE = Path("build/pict-verified-v1")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def fingerprint(path):
    """Record path resolution and metadata both before and after hashing."""
    before = stamp(path)
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(chunk)
    if stamp(path) != before:
        raise ValueError(f"Input changed while hashing: {path}")
    return [str(path), str(before[0]), checksum.hexdigest()], before


def stamp(path):
    real = path.resolve(strict=True)
    info = real.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Unsupported input: {path}")
    link = path.lstat()
    return real, (
        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode
    ), (link.st_dev, link.st_ino, link.st_ctime_ns)


def optional_stamp(path):
    try:
        return stamp(path)
    except FileNotFoundError:
        if os.path.lexists(path):
            raise ValueError(f"Dangling input: {path}") from None
        return None


def tools(generator, checker):
    if (
        sys.platform != "darwin"
        or "PICT_EXE" in os.environ
        or "PICT_CHECK_EXE" in os.environ
        or "NODE_OPTIONS" in os.environ
        or any(name.startswith(("DYLD_", "LD_")) for name in os.environ)
        or any(not os.path.isabs(entry) for entry in os.get_exec_path())
    ):
        raise ValueError("Unsupported tool environment")

    commands = {
        name: Path(shutil.which(name) or "")
        for name in ("pict", "pict-check", "node", "sed", "diff")
    }
    if commands["pict"] != Path(generator) or commands["pict-check"] != Path(checker):
        raise ValueError("Unsupported tool lookup")
    if [commands[name] for name in ("sed", "diff")] != list(
        map(Path, ("/usr/bin/sed", "/usr/bin/diff"))
    ):
        raise ValueError("Unsupported system tools")

    dependencies = [
        LAUNCHER,
        Path(__file__),
        Path("/bin/sh"),
        Path("/usr/bin/env"),
        Path("/System/Library/CoreServices/SystemVersion.plist"),
        *commands.values(),
    ]
    records = {path: fingerprint(path) for path in dependencies}
    if records[commands["pict-check"]][0][2] != CHECKER_SHA256:
        raise ValueError("Unsupported checker")

    for name in ("pict", "node"):
        executable = commands[name]
        real = records[executable][1][0]
        # Recognize Homebrew PICT and a Volta-installed Node binary. Unknown launchers may load additional code.
        if name == "pict" and not real.match("/opt/homebrew/Cellar/pict/*/bin/pict"):
            raise ValueError("Unsupported PICT installation")
        if name == "node" and not real.match(str(Path.home() / ".volta/tools/image/node/*/bin/node")):
            raise ValueError("Unsupported Node installation")
        linked = subprocess.check_output(
            ["/usr/bin/otool", "-L", str(executable)], stderr=subprocess.DEVNULL, text=True
        ).splitlines()[1:]
        if not linked or any(
            not line.strip().startswith(("/usr/lib/", "/System/Library/")) for line in linked
        ):
            raise ValueError("Unsupported dynamic libraries")

    for directory in records[commands["pict-check"]][1][0].parents:
        package = directory / "package.json"
        if optional_stamp(package) is not None:
            raise ValueError("Unsupported checker package scope")
        records[package] = ([str(package), None], None)

    environment = {name: value for name, value in os.environ.items() if name not in {"_", "SHLVL"}}
    key = [platform.platform(), environment, [value[0] for value in records.values()]]
    return key, commands, {path: value[1] for path, value in records.items()}


def unchanged(commands, tool_stamps, input_stamps):
    try:
        return all(shutil.which(name) == str(path) for name, path in commands.items()) and all(
            optional_stamp(path) == previous
            for records in (tool_stamps, input_stamps)
            for path, previous in records.items()
        )
    except (OSError, ValueError):
        return False


def input_key(model, output, seed):
    keys = []
    stamps = {}
    for path in (model, output, seed):
        if path == seed and optional_stamp(path) is None:
            keys.append([str(path), None])
            stamps[path] = None
        else:
            key, stamps[path] = fingerprint(path)
            keys.append(key)
    return keys, stamps


def read_receipt(path, key, output_hash):
    try:
        payload = path.read_bytes()
        checksum, body = payload.split(b"\n", 1)
        if checksum != digest(body).encode():
            return None
        record = json.loads(body)
        if record["key"] == key and record["generated"] == output_hash:
            return bytes.fromhex(record["stdout"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def publish(path, key, generated_hash, stdout):
    body = encode({"key": key, "generated": generated_hash, "stdout": stdout.hex()})
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as target:
            temporary = Path(target.name)
            target.write(digest(body).encode() + b"\n" + body)
        temporary.replace(path)
    except OSError:
        pass
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def check(model, generated):
    result = subprocess.run(
        ["/bin/sh", str(LAUNCHER), "--receipt-check", model, generated],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    sys.stdout.buffer.write(result.stdout)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(result.stderr)
    sys.stderr.buffer.flush()
    return result


def run(models, tool_key, commands, tool_stamps):
    failed = []
    with tempfile.TemporaryDirectory() as directory:
        for model in models:
            output = model.with_suffix(".tsv")
            seed = model.with_suffix(".seed.tsv")
            receipt = CACHE / output.with_suffix(".json").name
            generated = Path(directory) / output.name
            keys = None
            try:
                keys, input_stamps = input_key(model, output, seed)
            except (OSError, ValueError):
                pass
            if keys is not None:
                # The model bytes include the order directive, and the launcher defines the argument order.
                key = digest(encode([tool_key, "--receipt-check", keys]))
                output_hash = keys[1][2]
                cached = read_receipt(receipt, key, output_hash)
                if cached is not None and unchanged(commands, tool_stamps, input_stamps):
                    sys.stdout.buffer.write(cached)
                    sys.stdout.buffer.flush()
                    continue

            result = check(model, generated)
            if result.returncode:
                failed.append(model.stem)
                continue
            if not result.stderr and keys is not None and unchanged(commands, tool_stamps, input_stamps):
                try:
                    generated_hash = fingerprint(generated)[0][2]
                except (OSError, ValueError):
                    continue
                if generated_hash == output_hash and unchanged(commands, tool_stamps, input_stamps):
                    publish(receipt, key, generated_hash, result.stdout)
    if failed:
        sys.stderr.write(f"[pict] failed models: {' '.join(failed)}\n")
        sys.stderr.flush()
        return 1
    return 0


def main():
    try:
        tool_key, commands, tool_stamps = tools(*sys.argv[1:3])
        CACHE.mkdir(parents=True, exist_ok=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        return subprocess.call(["/bin/sh", str(LAUNCHER), "--no-cache"])
    return run(map(Path, sys.argv[3:]), tool_key, commands, tool_stamps)


if __name__ == "__main__":
    sys.exit(main())
