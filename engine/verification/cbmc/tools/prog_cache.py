"""Reuse clean program-only scanner rows within one trusted, stable checkout."""

from concurrent.futures import ThreadPoolExecutor
import json
import locale
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys

TOOLS = Path(__file__).resolve().parent
SCANNERS = [TOOLS / "scan.py", TOOLS / "scan2.py"]
SEED = runpy.run_path(str(TOOLS.parents[2] / "scripts/cbmc-cache-seed.py"))
digest = SEED["digest"]


def environment():
    try:
        evidence = [
            SEED["fingerprint"]("cbmc", "clang", ""),
            [SEED["executable_identity"](name) for name in ("timeout", "python3", sys.executable)],
            sys.version,
            [digest(path.read_bytes()) for path in [*SCANNERS, TOOLS / "run_prog.sh", Path(__file__)]],
        ]
        return digest(json.dumps(evidence).encode())
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def open_cache():
    try:
        Path("build").mkdir(exist_ok=True)
        build = os.open("build", SEED["DIRECTORY"])
        try:
            try:
                os.mkdir("cbmc-prog-cache", dir_fd=build)
            except FileExistsError:
                pass
            return os.open("cbmc-prog-cache", SEED["DIRECTORY"], dir_fd=build)
        finally:
            os.close(build)
    except OSError:
        return None


def input_key(identity, command):
    """Use CBMC's actual preprocessor, including builtins and harness-specific flags."""
    if not identity:
        return None
    result = subprocess.run([*command[:-1], "--preprocess"], capture_output=True)
    if result.returncode or not result.stdout.strip():
        return None
    return digest(json.dumps([identity, command, digest(result.stdout), digest(result.stderr)]).encode())


def read_receipt(cache, key, name):
    data = SEED["read_regular"](cache, key + ".ok", 4 * 1024 * 1024)
    if not data:
        return None
    checksum, _, body = data.partition(b"\n")
    size, separator, rows = body.partition(b"\n")
    if checksum != digest(key.encode() + body).encode() or not separator or not re.fullmatch(rb" *[1-9][0-9]*", size):
        return None
    if rows and (not rows.endswith(b"\n") or any(not row.startswith(name + b"\tok\t") for row in rows.splitlines())):
        return None
    return size, rows


def publish(cache, key, size, rows):
    # A clean scan2 table is always empty. scan.py can emit harmless rows that must be replayed verbatim.
    body = size + b"\n" + rows
    data = digest(key.encode() + body).encode() + b"\n" + body
    try:
        SEED["publish"](cache, key + ".ok", data, replace=True)
    except OSError:
        pass


def commands(out):
    raw = sys.stdin.buffer.read()
    records = raw.split(b"\0\0")
    jobs = {}
    for record in records[:-1]:
        command = [os.fsdecode(value) for value in record.split(b"\0")]
        if len(command) < 4 or command[-4] != "--function" or command[-1] != "--program-only" or not re.fullmatch(r"\w+", command[-3]):
            raise ValueError("invalid program scan command")
        jobs[command[-3] + ".ssa"] = command
    if records[-1] or not jobs or len(jobs) != len((out / "jobs.txt").read_bytes().splitlines()):
        raise ValueError("missing or duplicate program scan command")
    return jobs


def scan(out, run_dir, ordered, missing, cached):
    paths = [run_dir / name for name in missing]
    tables = []
    for scanner in SCANNERS:
        rows = dict(cached) if scanner == SCANNERS[0] else dict.fromkeys(cached, b"")
        rows.update({name: bytearray() for name in missing})
        if paths:
            result = subprocess.run([sys.executable, "-I", scanner, *paths], stdout=subprocess.PIPE)
            if result.returncode:
                print(f"run_prog: {scanner.name} failed", file=sys.stderr)
                return None
            for line in result.stdout.splitlines(keepends=True):
                rows[os.fsdecode(line.partition(b"\t")[0])].extend(line)
        (out / (scanner.stem + ".tsv")).write_bytes(b"".join(rows[name] for name in ordered))
        tables.append(rows)
    first, second = tables
    # Both tables go to the shell for the final verdict, including findings that preclude publication.
    if any(b"\tSUS\t" in data for data in first.values()) or any(second.values()):
        return {}
    return first


def run(out, cache, run_dir, lock_fds):
    jobs = commands(out)
    identity = environment() if cache is not None else None
    keys = {}
    sizes = {}
    cached = {}

    def check(name):
        command = jobs[name]
        key = keys[name] = input_key(identity, command)
        if key:
            receipt = read_receipt(cache, key, os.fsencode(name))
            if receipt:
                sizes[name], cached[name] = receipt
                return 0
        with (run_dir / name).open("xb+") as stream:
            status = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, pass_fds=lock_fds).returncode
            stream.seek(0)
            sizes[name] = subprocess.check_output(["wc", "-c"], stdin=stream).rstrip()
        return status

    workers = int(os.getenv("CBMC_PROG_JOBS") or "4")
    # xargs -P 0 in the uncached path allows every harness to run concurrently.
    with ThreadPoolExecutor(max_workers=workers or len(jobs)) as pool:
        statuses = dict(zip(jobs, pool.map(check, jobs)))
        log = "".join(f"{name[:-4]} rc={rc} {sizes[name].decode()}B\n" for name, rc in statuses.items())
        (out / "jobs.log").write_text(log)
        print(log, end="", flush=True)
        success = sum(rc == 0 for rc in statuses.values())
        if success != len(jobs):
            print(f"run_prog: {success} of {len(jobs)} harnesses finished with rc=0", file=sys.stderr)
            return 1

        # Match Bash's glob order without including any SSA left by another run.
        locale.setlocale(locale.LC_COLLATE, "")
        ordered = sorted(jobs, key=locale.strxfrm)
        missing = [name for name in ordered if name not in cached]
        clean = scan(out, run_dir, ordered, missing, cached)
        if clean is None:
            return 2
        if identity and environment() != identity:
            raise ValueError("program scan tools changed during verification")
        if not clean:
            return 0

        # Publish diagnostics before evidence. The shell retains all other SSA on early exit.
        for name in missing:
            (run_dir / name).replace(out / "prog" / name)

        def record(name):
            key = keys[name]
            if key and key == input_key(identity, jobs[name]):
                publish(cache, key, sizes[name], clean[name])

        list(pool.map(record, missing))
    return 0


if __name__ == "__main__":
    directory = open_cache()
    try:
        sys.exit(run(Path(sys.argv[1]), directory, Path(sys.argv[2]), tuple(map(int, sys.argv[3:]))))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"run_prog: {exc}")
    finally:
        if directory is not None:
            os.close(directory)
