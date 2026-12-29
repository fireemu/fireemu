"""Supervise immutable Python source generations while keeping the daemon's IPC descriptors."""

import functools
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

from .framing import FrameWriter, ProtocolError, read_payload


# `functions.ignore` is read as firebase-tools reads it (`createIgnoreMatcher`): each entry is a minimatch glob with
# `matchBase` and `dot`, so a pattern without a slash is matched against the last path segment.
_GLOBSTAR = object()

# A short pattern can name millions of paths (`{1..999999}`, or `{a,b}` repeated), so its expansion is bounded.
_MAX_BRACE_EXPANSIONS = 256


class _PatternError(ValueError):
    """A glob the runner does not compile."""


def _bounded(count):
    if count > _MAX_BRACE_EXPANSIONS:
        raise _PatternError(f"its braces expand to more than {_MAX_BRACE_EXPANSIONS} patterns")


def _brace_end(text, start):
    """The index of the brace that closes `text[start]`, or -1."""
    depth = 0
    index = start
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def _brace_parts(text):
    """The comma-separated alternatives of a brace body, split at its own level."""
    parts, depth, begin, index = [], 0, 0, 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(text[begin:index])
            begin = index + 1
        index += 1
    return [*parts, text[begin:]]


def _expand_braces(text):
    """`a{b,c}d` as `abd` and `acd`, and `{1..3}` as its numbers. A brace without alternatives stays literal."""
    index = 0
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        end = _brace_end(text, index) if text[index] == "{" else -1
        if end < 0:
            index += 1
            continue
        body = text[index + 1 : end]
        parts = _brace_parts(body)
        sequence = re.fullmatch(r"(-?\d{1,6})\.\.(-?\d{1,6})", body)
        if sequence:
            first, last = int(sequence[1]), int(sequence[2])
            _bounded(abs(last - first) + 1)
            step = 1 if first <= last else -1
            parts = [str(number) for number in range(first, last + step, step)]
        elif len(parts) == 1:
            parts = [f"{{{option}}}" for option in _expand_braces(body)]
        else:
            _bounded(len(parts))
            parts = [option for part in parts for option in _expand_braces(part)]
        rests = _expand_braces(text[end + 1 :])
        _bounded(len(parts) * len(rests))
        return [text[:index] + part + rest for part in parts for rest in rests]
    return [text]


def _segment_regex(segment):
    """One path segment of a glob as a regular expression."""

    def translate(text, tail):
        output, index = "", 0
        while index < len(text):
            char = text[index]
            index += 1
            if char == "\\" and index < len(text):
                output += re.escape(text[index])
                index += 1
            elif char in "?*+@!" and text[index : index + 1] == "(" and ")" in text[index:]:
                depth, end = 0, index
                while end < len(text):
                    depth += {"(": 1, ")": -1}.get(text[end], 0)
                    if depth == 0:
                        break
                    end += 1
                if depth:
                    output += re.escape(char)
                    continue
                options, begin, level = [], index + 1, 0
                for at in range(index + 1, end + 1):
                    level += {"(": 1, ")": -1}.get(text[at], 0)
                    if at == end or (text[at] == "|" and level == 0):
                        options.append(text[begin:at])
                        begin = at + 1
                group = "|".join(translate(option, "") for option in options)
                if char == "!":
                    rest = translate(text[end + 1 :], tail)
                    return f"{output}(?:(?!(?:{group}){rest}{tail}\\Z)[^/]*?){rest}"
                output += f"(?:{group}){'' if char == '@' else char}"
                index = end + 1
            elif char == "*":
                output += "[^/]*?"
            elif char == "?":
                output += "[^/]"
            elif char == "[":
                negated = text[index : index + 1] in ("!", "^")
                begin = index + negated
                end = text.find("]", begin + 1)
                if end < 0:
                    output += re.escape(char)
                    continue
                body = text[begin:end].replace("\\", "\\\\").replace("[", "\\[").replace("^", "\\^")
                output += f"[{'^' if negated else ''}{body}]"
                index = end + 1
            else:
                output += re.escape(char)
        return output

    return re.compile(rf"(?!\.\.?\Z)(?=.){translate(segment, '')}\Z", re.DOTALL)


@functools.lru_cache(maxsize=1024)
def _compile_glob(pattern):
    """`(negated, alternatives)` of a glob, each alternative a list of segments. A comment has no alternative, and
    neither has a glob that does not compile: it covers nothing, negated or not, and is reported once."""
    pattern = pattern.strip()
    if pattern.startswith("#"):
        return False, ()
    body = pattern.lstrip("!")
    negated = (len(pattern) - len(body)) % 2 == 1
    alternatives = []
    try:
        for option in _expand_braces(body):
            segments = re.split("/+", option)
            alternatives.append(
                [_GLOBSTAR if part == "**" else _segment_regex(part) if part else "" for part in segments]
            )
    except (_PatternError, re.error, OverflowError, RecursionError) as exc:
        print(f"[functions] functions.ignore: {ascii(pattern[:200])} is not a usable pattern and covers nothing: {exc}",
              file=sys.stderr)
        return False, ()
    return negated, tuple(alternatives)


def _segments_match(parts, segments):
    # `reached` holds every count of path segments the glob so far can consume.
    reached = {0}
    for position, segment in enumerate(segments):
        if segment is _GLOBSTAR:
            # A trailing `**` stands for what is inside a directory, not for the directory.
            least = 1 if position == len(segments) - 1 else 0
            following = set()
            for start in reached:
                end = start
                while end < len(parts) and parts[end] not in (".", ".."):
                    end += 1
                following.update(range(start + least, end + 1))
            reached = following
        else:
            reached = {
                start + 1
                for start in reached
                if start < len(parts) and (parts[start] == segment if segment == "" else segment.match(parts[start]))
            }
        if not reached:
            return False
    return len(parts) in reached


def _glob_matches(path, compiled):
    negated, alternatives = compiled
    parts = re.split("/+", path)
    base = [next((part for part in reversed(parts) if part), "")]
    matched = any(_segments_match(base if len(segments) == 1 else parts, segments) for segments in alternatives)
    return matched != negated


def ignored(path, patterns, root=None):
    """Whether an entry of `functions.ignore` covers `path`, a POSIX path relative to the source directory `root`."""
    for pattern in patterns:
        compiled = _compile_glob(pattern)
        candidates = [path] if root is None else [path, f"{root}/{path}"]
        results = [_glob_matches(candidate, compiled) for candidate in candidates]
        if all(results) if compiled[0] else any(results):
            return True
    return False


def capture(source, destination=None, patterns=(), match_root=None):
    """Hash logical paths and contents, expanding aliases separately and rejecting cycles.

    `patterns` are matched below `match_root`, the directory they were written for. It is `source` unless `source` is a
    snapshot of it."""
    match_root = (source if match_root is None else match_root).as_posix()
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
            if destination is None and ignored(path.relative_to(source).as_posix(), patterns, match_root):
                continue
            entries += 1
            if entries > 100000:
                raise ValueError("Functions source trees may contain at most 100000 entries")
            paths.append(path)
        for path in sorted(paths):
            if path.name in {".git", "node_modules", "__pycache__"} or path.suffix in {".pyc", ".pyo"}:
                continue
            if root == source and path.name in {"venv", ".venv"}:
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
        def has_python(env_name):
            try:
                return (source / env_name / "bin/python").is_file()
            except OSError:
                return False
        name = ".venv" if not has_python("venv") and has_python(".venv") else "venv"
        (destination / name).symlink_to((source / name).resolve(strict=True))
    return digest.digest(), max(0.5, entries / 20000, (256 * 1024 * 1024 - remaining) / (64 * 1024 * 1024))


def stop(worker):
    if worker.poll() is None:
        worker.terminate()
    try:
        worker.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        worker.kill()
        worker.wait()
    worker.stdin.close()
    worker.stdout.close()


class Generation:
    """A snapshot remains owned until all workers have finished their last requests."""

    def __init__(self):
        self.snapshot = tempfile.TemporaryDirectory(prefix="fireemu-python-", dir=os.environ.get("FIREEMU_PYTHON_SANDBOX"))
        self.number = 0
        self.launches = {}
        self.hellos = {}
        self.restarting = {}
        self.requests = {}
        self.recent_requests = {}
        self.root = Path(self.snapshot.name).resolve()
        self.workers = {}

    def close(self):
        for worker in self.workers.values():
            if worker.poll() is None:
                worker.terminate()
        for worker in self.workers.values():
            stop(worker)
        self.snapshot.cleanup()


def _worker_specs(functions):
    # Regional entries share one process and its complete manifest.
    workers = {}
    for item in functions:
        name = item["name"]
        first = workers.setdefault(name, item)
        for field in ("secrets", "entryPoint", "signature"):
            if first.get(field) != item.get(field):
                raise ValueError(f"Conflicting regional {field} for Python function {name} with isolation=function")
    return workers.values()


def _discovery_timeout():
    value = os.environ.get("FUNCTIONS_DISCOVERY_TIMEOUT", "")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value):
        return 15.0
    secs = int(value)
    return 15.0 if secs > 0xFFFFFFFF else float(min(secs, 600))


def supervise(args):
    index = args.index("--source") + 1
    source = Path(args[index]).resolve(strict=True)
    isolated = os.environ.pop("FIREEMU_PYTHON_ISOLATE", "") == "1"
    writer = FrameWriter(sys.stdout.buffer)
    inbox = queue.Queue(maxsize=128)
    active = candidate = previous = plan = None
    diagnostics = False
    retired = []
    clock = json.loads(os.environ.get("FIREEMU_CLOCK_JSON", "{}"))
    clock_anchor = time.monotonic_ns()
    patterns = []
    pending_clocks = {}
    invocations = {}
    clock_sequence = 0

    def state(name, alive):
        worker = active.workers[name]
        writer.write({"type": "worker:state", "name": name, "alive": alive, "generation": active.number,
                      "pid": worker.pid, "httpPort": active.hellos[name]["httpPort"] if alive else None})

    def spawn(command, env, root):
        env = dict(env, FIREEMU_CLOCK_JSON=json.dumps(launch_clock()))
        worker = subprocess.Popen([sys.executable, sys.argv[0], *command], cwd=root,
                                  env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        threading.Thread(target=read, args=(worker.stdout, worker), daemon=True).start()
        return worker

    def fail_invocations(worker):
        for key, child in list(invocations.items()):
            if child is worker:
                del invocations[key]
                writer.write({"type": "result", "invocationId": key, "ok": False, "error": "Python worker exited"})

    def restart(name):
        state(name, False)
        old = active.workers.pop(name)
        active.requests.pop(old, None)
        active.recent_requests.pop(old, None)
        fail_invocations(old)
        stop(old)
        command, env = active.launches[name]
        try:
            worker = spawn(command, env, active.root)
        except OSError as exc:
            print(f"[functions] {name}: {exc}", file=sys.stderr)
            return
        active.workers[name] = worker
        active.restarting[worker] = name

    def replacement(worker, message):
        name = active.restarting[worker]
        if message and message["type"] == "hello":
            prior = active.hellos[name]
            if (message["manifest"] == prior["manifest"] and
                    message.get("localJwks") == prior.get("localJwks") and
                    bool(message["httpPort"]) == bool(prior["httpPort"])):
                active.hellos[name] = message
                if "revision" in clock:
                    try:
                        FrameWriter(worker.stdin).write({**launch_clock(), "type": "clock:set", "invocationId": "clk-ready"})
                    except BrokenPipeError:
                        worker.kill()
                    return
                del active.restarting[worker]
                state(name, True)
                return
        elif message and message.get("invocationId") == "clk-ready" and message.get("ok"):
            del active.restarting[worker]
            state(name, True)
            return
        elif message and message["type"] == "log":
            writer.write(message)
            return
        del active.restarting[worker]
        stop(active.workers.pop(name))
        print(f"[functions] {name}: replacement failed discovery", file=sys.stderr)

    def acknowledge(worker, key, ok=True):
        original, pending = pending_clocks[key]
        if worker is not None and worker not in pending:
            return
        pending.discard(worker)
        if not pending or not ok:
            del pending_clocks[key]
            writer.write({"type": "clock:ack", "invocationId": original, "ok": ok})

    def launch_clock():
        current = clock.copy()
        if current.get("following"):
            delta = time.monotonic_ns() - clock_anchor
            for key in ("instantNanos", "elapsedNanos"):
                current[key] = str(int(current[key]) + delta)
        return current

    def shutdown(*_):
        raise SystemExit(0)

    def read(stream, worker=None):
        try:
            while payload := read_payload(stream):
                inbox.put((worker, json.loads(payload), payload))
        except (OSError, ValueError, ProtocolError):
            pass
        finally:
            inbox.put((worker, None, None))

    def receive(expected=(), sender=None, timeout=15):
        """Continue servicing the live workers during discovery and the daemon's validation."""
        nonlocal clock_anchor, clock_sequence
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise queue.Empty
            worker, message, payload = inbox.get(timeout=remaining)
            if worker and message is None:
                fail_invocations(worker)
                if worker.poll() is None:
                    worker.kill()
                    worker.wait()
                for key in list(pending_clocks):
                    acknowledge(worker, key, False)
            if worker and message and message["type"] == "result" and message.get("invocationId") in pending_clocks:
                ok = message.get("ok") is True
                acknowledge(worker, message["invocationId"], ok)
                if not ok:
                    worker.kill()
                continue
            if active and worker in active.restarting:
                replacement(worker, message)
                continue
            if message is None:
                if worker is None:
                    shutdown()
                if active and worker in active.workers.values():
                    if not isolated:
                        raise SystemExit(1)
                    restart(next(name for name, child in active.workers.items() if child is worker))
                    continue
                if candidate and worker in candidate.workers.values():
                    if "python:accept" in expected:
                        # Consume the decision for this hello even if the candidate has already exited.
                        continue
                    raise ValueError("Python worker failed discovery")
                continue
            kind = message["type"]
            if worker is sender and worker and kind == "python:failure" and "hello" in expected:
                raise ValueError(message.get("message") or "Python worker failed discovery")
            if worker is sender and kind in expected:
                return message
            if worker:
                if kind == "log":
                    writer.write(message)
                elif kind == "worker:request" and active and worker in active.workers.values():
                    active.requests.setdefault(worker, set()).add(message["requestId"])
                elif kind == "worker:finished" and active and worker in active.requests:
                    request_id = message["requestId"]
                    if request_id in active.requests[worker]:
                        active.requests[worker].remove(request_id)
                        # A timeout can cross the response on the two independent IPC streams.
                        recent = active.recent_requests.setdefault(worker, {})
                        recent[request_id] = None
                        if len(recent) > 256:
                            del recent[next(iter(recent))]
                elif kind == "result" and invocations.get(message.get("invocationId")) is worker:
                    del invocations[message["invocationId"]]
                    writer.write(message)
            elif kind == "shutdown":
                shutdown()
            elif kind == "clock:set":
                clock.update(message)
                clock_anchor = time.monotonic_ns()
                clock_sequence += 1
                key = f"clk-sync-{clock_sequence}"
                pending = {child for group in (active, candidate) if group for child in group.workers.values()}
                pending_clocks[key] = message["invocationId"], pending
                for child in pending.copy():
                    try:
                        FrameWriter(child.stdin).write({**message, "invocationId": key})
                    except BrokenPipeError:
                        if key in pending_clocks:
                            acknowledge(child, key, False)
                if key in pending_clocks:
                    acknowledge(None, key)
            elif kind == "python:drain":
                for old in retired:
                    if old.number == message["generation"]:
                        for child in old.workers.values():
                            try:
                                FrameWriter(child.stdin).write({"type": "shutdown"})
                            except BrokenPipeError:
                                pass
            elif kind == "invoke" and active:
                child = active.workers.get(message["function"] if isolated else "")
                try:
                    if child is None or child in active.restarting:
                        raise BrokenPipeError
                    # Preserve raw CloudEvent data, including numeric spelling.
                    child.stdin.write(str(len(payload)).encode() + b"\n" + payload)
                    child.stdin.flush()
                    invocations[message["invocationId"]] = child
                except BrokenPipeError:
                    writer.write({"type": "result", "invocationId": message["invocationId"], "ok": False,
                                  "error": "Python worker unavailable"})
            elif kind == "worker:recycle" and active:
                if not isolated:
                    raise SystemExit(1)
                name = message["function"]
                child = active.workers.get(name)
                if ("requestId" in message and message["requestId"] not in active.requests.get(child, ())
                        and message["requestId"] not in active.recent_requests.get(child, ())):
                    continue
                if child and child not in active.restarting:
                    restart(name)

    def launch(name, extra):
        command = args.copy()
        command[index] = str(candidate.root)
        if name:
            command.extend(["--function", name])
        env = dict(environment, **extra)
        candidate.launches[name] = command, env
        worker = spawn(command, env, candidate.root)
        candidate.workers[name] = worker
        if diagnostics:
            writer.write({"type": "python:starting"})
        startup_timeout = _discovery_timeout()
        try:
            hello = receive(("hello",), worker, timeout=startup_timeout)
        except queue.Empty as exc:
            raise RuntimeError(
                f"Python discovery timed out after {round(startup_timeout * 1000)}ms "
                "(set FUNCTIONS_DISCOVERY_TIMEOUT in seconds to increase)"
            ) from exc
        if "revision" in clock:
            # A clock change may have arrived while the SDK was importing the codebase.
            FrameWriter(worker.stdin).write({**launch_clock(), "type": "clock:set", "invocationId": "clk-ready"})
            while True:
                result = receive(("result",), worker)
                if result["invocationId"] == "clk-ready":
                    if not result["ok"]:
                        raise ValueError("Python clock synchronization failed")
                    break
        candidate.hellos[name] = hello
        return hello

    generation = 0
    signal.signal(signal.SIGTERM, shutdown)
    daemon_input = os.fdopen(os.dup(sys.stdin.fileno()), "rb")
    threading.Thread(target=read, args=(daemon_input,), daemon=True).start()
    try:
        while True:
            for old in retired.copy():
                if all(worker.poll() is not None for worker in old.workers.values()):
                    old.close()
                    retired.remove(old)
            delay = 0.5
            try:
                stamp, delay = capture(source, patterns=patterns) if active else (None, delay)
                if active is None or stamp != previous:
                    candidate = Generation()
                    full_stamp, _ = capture(source, candidate.root)
                    writer.write({"type": "python:refresh", "snapshot": candidate.root.name})
                    settings = receive(("python:environment",))
                    diagnostics = settings.get("diagnostics", False)
                    patterns = settings["ignore"]
                    if "variables" not in settings:
                        raise ValueError("invalid Functions dotenv")
                    environment = {**settings["variables"], **os.environ}
                    database = settings["variables"].get("FIREBASE_DATABASE_EMULATOR_HOST")
                    if database and environment.get("FIREBASE_DATABASE_EMULATOR_HOST") == "127.0.0.1:1":
                        environment["FIREBASE_DATABASE_EMULATOR_HOST"] = database
                        config = json.loads(environment["FIREBASE_CONFIG"])
                        config["databaseURL"] = f"https://{config['projectId']}-default-rtdb.firebaseio.com"
                        environment["FIREBASE_CONFIG"] = json.dumps(config)
                    environment["FIREEMU_LOCAL_SECRETS_JSON"] = json.dumps(settings["secrets"])
                    environment.update(FIREEMU_ORIGINAL_SOURCE=str(source), FIREEMU_SNAPSHOT_SOURCE=str(candidate.root),
                                       PYTHONPATH=str(candidate.root))
                    snapshot_stamp, delay = capture(candidate.root, patterns=patterns, match_root=source)
                    if active and snapshot_stamp != stamp:
                        raise ValueError("Python source changed during snapshot")
                    previous = snapshot_stamp
                    hello = launch("", {})
                    if isolated:
                        if plan is None:
                            writer.write({**hello, "type": "isolation:discovery"})
                            plan = receive(("isolation:plan",))
                        stop(candidate.workers.pop(""))
                        ports = {}
                        specs = {}
                        for spec in hello["manifest"]["functions"]:
                            specs.setdefault(spec["name"], []).append(spec)
                        for item in _worker_specs(plan["functions"]):
                            name = item["name"]
                            if name not in specs:
                                raise ValueError("isolated function removed")
                            allowed = item.get("secrets", specs[name][0].get("platformOptions", {}).get("secrets", []))
                            extra = {key: settings["secrets"][key] for key in allowed if key in settings["secrets"]}
                            extra.update(K_SERVICE=name, FUNCTION_TARGET=item["entryPoint"],
                                         FUNCTION_SIGNATURE_TYPE=item["signature"], FIREEMU_LOCAL_SECRETS_JSON="{}")
                            child = launch(name, extra)
                            if child["manifest"]["functions"] != specs[name]:
                                raise ValueError("isolated function manifest changed during startup")
                            if child.get("localJwks") is not True:
                                hello["localJwks"] = False
                            ports[name] = child["httpPort"] or 0
                        hello.update(ports=ports, httpPort=max(ports.values(), default=0) or None)
                    if capture(source)[0] != full_stamp:
                        previous = None
                        raise ValueError("Python source changed during discovery")
                    writer.write(hello)
                    # Only a decision or daemon EOF can retire this handshake. A late accept must never target another hello.
                    decision = receive(("python:accept", "python:reject"), timeout=None)
                    if decision["type"] == "python:accept":
                        number = decision.get("generation", generation + 1)
                        alive = all(worker.poll() is None for worker in candidate.workers.values())
                        writer.write({"type": "python:activated", "generation": number, "ok": alive})
                        if not alive:
                            raise ValueError("Python worker exited before activation")
                        old, active, candidate = active, candidate, None
                        generation = number
                        active.number = generation
                        if old:
                            retired.append(old)
                        if isolated:
                            for name in active.workers:
                                state(name, True)
            except (OSError, ValueError, RuntimeError, queue.Empty) as exc:
                message = str(exc) or "Python discovery timed out"
                if diagnostics:
                    writer.write({"type": "python:refresh", "failure": message[:1024]})
                else:
                    print(f"[functions] {message}", file=sys.stderr)
                if active is None:
                    return 1
            finally:
                if candidate:
                    candidate.close()
                    candidate = None
            try:
                receive(timeout=delay)
            except queue.Empty:
                pass
    finally:
        for generation in [active, *retired]:
            if generation:
                generation.close()
