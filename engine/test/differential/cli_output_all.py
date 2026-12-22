"""Compare both CLI streams and exit status against the Rust reference."""
import argparse
from collections import Counter
from contextlib import contextmanager, nullcontext
import csv
import difflib
import json
import os
from pathlib import Path
import random
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time

from cli_doctor import doctor_reference

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ["--project", "demo-output"]
FLAGS = ["--only", "auth", "--auth-port", "0", "--http-port", "0", "--hub-port", "auto", "--logging-port", "0"]
UP = ("up", "emulators:start")
EXEC = ("exec", "emulators:exec")
CLIENTS = ("env", "clock", "ctl", "emulators:export")
SIGNALS = {"interrupt": signal.SIGINT, "terminate": signal.SIGTERM, "eof": None}


def arguments(command, shape):
    prefix = ["config", command] if command in ("show", "lint", "schema") else [command]
    if shape == "topic":
        return ["help", *prefix]
    if shape in ("help", "unknown"):
        return prefix + ["--help" if shape == "help" else "--unknown"]
    if shape == "normal":
        if command in UP + EXEC:
            return prefix + FLAGS + (["--ui-port", "auto"] if command in UP else []) + ["--project", "demo-child"] + (
                [] if command in UP else ["--", "sh", "-c", "echo child; echo diagnostic >&2; exit 7"])
        if command in CLIENTS:
            return prefix + {"clock": ["get"], "ctl": ["GET", "/v1/sessions/default"],
                             "emulators:export": ["out"]}.get(command, []) + PROJECT
        return prefix + {"init": ["--yes"], "config": ["show"]}.get(command, [])
    if command in EXEC and shape == "missing":
        return prefix
    if command in ("ctl", "emulators:export", "config", "clock", "help", "version"):
        return prefix + ([] if shape == "missing" else ["bogus"])
    flag = {"init": "--profile", "doctor": "--connect", "env": "--project", "schema": "--out"}.get(
        command, "--auth-port" if command in UP + EXEC else "--only")
    return prefix + [flag] + ([] if shape == "missing" else ["missing/file" if command == "schema" else "bad!"])


@contextmanager
def suite(binary, cwd, env, args, result, stop=None):
    ready = cwd / "ready.json"
    flags = ["--owner-stdin", "--ready-file", ready]
    if args[0] in EXEC:
        marker = cwd / "running"
        flags.extend(["--", sys.executable, "-c", "import pathlib,signal,time; signal.signal(signal.SIGINT,signal.SIG_DFL); pathlib.Path('running').touch(); time.sleep(30)"])
    else:
        marker = ready
    with subprocess.Popen([binary, *args, *flags], cwd=cwd, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            deadline = time.monotonic() + 15
            while not marker.exists():
                if child.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError((binary, args, child.poll()))
                time.sleep(.01)
            json.loads(ready.read_bytes())
            yield
            if stop:
                child.send_signal(stop)
                child.wait(timeout=10)
        finally:
            try:
                out, err = child.communicate(timeout=10)
                result.extend((child.returncode, out, err))
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()


def normalize(raw, root, binary):
    value = raw.decode().replace(str(root.resolve()), "<tmp>").replace(str(root), "<tmp>")
    value = value.replace(str(binary.parent.parent), "<target>" if binary.name == "fireemu" else "<workspace>")
    value = re.sub(r"(?<=\.file\.)\d+(?=\.\d+\.tmp)", "<pid>", value)
    ports = {}
    value = re.sub(r"(?<=127\.0\.0\.1:)[1-9]\d*", lambda m: ports.setdefault(m[0], f"<port-{len(ports)}>"), value)
    value = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+Z", "<time>", value)
    value = re.sub(r"""(?i)(control_token["' =:]+)[\w.-]+""", r'\1<token>', value)
    value = re.sub(r'("pid":\s*)\d+', r'\1<pid>', value)
    value = re.sub(r"(?m)^(fireemu (?:exec|up) \(v|ok fireemu +)\d+\.\d+\.\d+(?:-[\w.-]+)?", r"\1<version>", value)
    return re.sub(r'(?m)^(fireemu )\d+\.\d+\.\d+(?:-[\w.-]+)?$', r'\1<version>', value)


# `doctor` looks for runner-node/index.mjs beside the binary and in its parent; the native build also looks for its
# own workspace runner above the binary. Each implementation runs from a copy in a fresh install directory, so both see
# the same layout: none (no runner anywhere) or one with the bundled runner beside the binary.
INSTALLATIONS = ("installation", "bundled")


def install(binary, directory, bundled):
    bin_dir = directory / "bin"
    bin_dir.mkdir(parents=True)
    program = bin_dir / "fireemu"
    shutil.copy2(binary, program)
    if bundled:
        runner = bin_dir / "runner-node"
        runner.mkdir()
        (runner / "index.mjs").touch()
        (runner / "callable-app-check.mjs").write_text("const SUPPORTED_MAJORS = [6, 7];")
    return program


def observe(binary, rows, live, doctor=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = {k: v for k, v in os.environ.items() if "EMULATOR" not in k and not k.startswith(
            ("FIREEMU_", "FIREBASE_", "GCLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT"))}
        env["TMPDIR"] = tmp
        runner = root / "index.mjs"
        runner.touch()
        (root / "callable-app-check.mjs").write_text("const SUPPORTED_MAJORS = [6, 7];")
        env["FIREEMU_RUNNER_NODE"] = str(runner)
        fixture = []
        with suite(binary, root, env, ["up", *FLAGS, *PROJECT, "--ui-port", "0"], fixture) if live else nullcontext():
            for i, (command, shape, args) in enumerate(rows):
                cwd = root / str(i)
                cwd.mkdir()
                result = []
                if (command in UP and shape in ("normal", "export")) or shape in SIGNALS:
                    with suite(binary, cwd, env, args, result, SIGNALS.get(shape)):
                        pass
                else:
                    case_env = dict(env, FIRESTORE_EMULATOR_HOST="old.invalid:42") if shape == "warning" else env
                    program = doctor if command == "doctor" and doctor else binary
                    if shape in INSTALLATIONS:
                        case_env = env.copy()
                        del case_env["FIREEMU_RUNNER_NODE"]
                        program = install(program, root / f"install-{i}", shape == "bundled")
                    proc = subprocess.run([program, *args], cwd=cwd, env=case_env, stdin=subprocess.DEVNULL,
                                          capture_output=True, timeout=20)
                    result = [proc.returncode, proc.stdout, proc.stderr]
                if (cwd / "ready.json").exists() or (shape == "ready" and (cwd / "ready").exists()):
                    raise AssertionError(f"Ready file still present after {args}")
                yield result[0], normalize(result[1], root, binary), normalize(result[2], root, binary)
        if live and fixture[0]:
            raise RuntimeError(fixture)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--report", type=Path, help="Write normalized argv, status, stdout and stderr for both binaries")
    parser.add_argument("--count", type=int, default=8)
    parser.add_argument("--seed", type=int, default=793)
    opt = parser.parse_args()
    if opt.count < 0:
        parser.error("--count cannot be negative")
    known = json.loads((ROOT / "test/conformance/cli_output_all_known_differences.json").read_text())
    used = set()
    rng = random.Random(opt.seed)
    start = time.monotonic()
    matched = Counter()
    report = []
    failures = 0
    with (ROOT / "verification/pict/cli-output-all.tsv").open() as table:
        matrix = list(csv.DictReader(table, delimiter="\t"))
    for state in ("absent", "live"):
        rows = [(r["Command"], r["Shape"], arguments(r["Command"], r["Shape"])) for r in matrix if r["Suite"] == state]
        for command in (*UP, *EXEC, *CLIENTS, "doctor", "init", "capabilities", "config"):
            rows.append((command, "short-help", [command, "-h"]))
        for command, tail in (("clock", ["advance"]), ("clock", ["set"]), ("ctl", ["GET"]),
                              ("clock", ["advance", "bad"]), ("exec", ["--"]), ("init", ["--firebase-json"])):
            rows.append((command, "operand", [command, *tail]))
        if state == "absent":
            rows.extend(("doctor", shape, ["doctor"]) for shape in INSTALLATIONS)
            for shape in ("interrupt", "terminate", "eof"):
                rows.append(("exec", shape, ["exec", *FLAGS]))
            rows.append(("up", "terminate", ["up", *FLAGS, "--ui-port", "0"]))
            rows.append(("up", "plan", ["up", *FLAGS, "--plan"]))
            rows.append(("up", "quiet", ["up", *FLAGS, "--log-verbosity", "quiet", "--owner-stdin", "--ui-port", "0"]))
            rows.append(("exec", "shell", ["exec", *FLAGS, "echo shell"]))
            rows.append(("config", "json", ["config", "show", "--json"]))
            rows.append(("lint", "json", ["config", "lint", "--json"]))
            rows.append(("schema", "file", ["config", "schema", "--out", "schema.json"]))
            rows.extend(("root", "dispatch", args) for args in ([], ["--help"], ["-h"], ["-V"], ["--version"],
                                                               ["--version", "x"], ["bogus"]))
            rows.extend([("up", "interrupt", ["up", *FLAGS, "--ui-port", "auto"]), ("up", "export", ["up", *FLAGS, "--ui-port", "auto", "--export-on-exit", "out"]),
                         ("exec", "success", ["exec", *FLAGS, "--export-on-exit", "out", "--", "true"])])
            for shape, tail in (("warning", ["--", "true"]), ("seed", ["--seed", "echo planted", "--", "true"]),
                                ("quiet", ["--log-verbosity", "quiet", "--", "echo", "ok"]),
                                ("ready", ["--ready-file", "ready", "--", "test", "-s", "ready"]),
                                ("bad-ready", ["--ready-file", "missing/ready", "--", "true"]),
                                ("plan", ["--plan", "--", "true"])):
                rows.append(("exec", shape, ["exec", *FLAGS, *tail]))
            rows.append(("up", "bad-ready", ["up", *FLAGS, "--ui-port", "0", "--ready-file", "missing/ready", "--owner-stdin"]))
            for _ in range(opt.count):
                command = rng.choice(UP + EXEC)
                rows.append((command, "port", [command, "--auth-port", str(rng.randrange(65536, 100000))]))
            for arg in ("--config", "--firebase-json", "--only", "--hub-port", "--ui-port", "--logging-port", "--project", "--functions", "--import", "--export-on-exit", "--ready-file"):
                rows.append(("up", "missing", ["up", arg]))
        else:
            rows.append(("ctl", "not-found", ["ctl", "GET", "/v1/sessions/default/clock", *PROJECT]))
            for action in (["freeze"], ["advance", "5m"], ["resume"]):
                rows.append(("clock", action[0], ["clock", *action, *PROJECT]))
            for arg in ("--json", "--shell"):
                rows.append(("env", arg, ["env", arg, *PROJECT]))
        actual = list(observe(opt.native.resolve(), rows, state == "live"))
        reference = opt.reference.resolve()
        expected = list(observe(reference, rows, state == "live", doctor_reference(reference)))
        if len(rows) != len(actual) or len(rows) != len(expected):
            raise AssertionError("Missing CLI result")
        for (command, shape, args), left, right in zip(rows, actual, expected):
            if opt.report:
                fields = ("status", "stdout", "stderr")
                report.append(dict(suite=state, command=command, shape=shape, argv=args, matched=left == right,
                                   native=dict(zip(fields, left)), rust=dict(zip(fields, right))))
            if left == right:
                matched[command] += 1
                continue
            key = f"{state}/{command}/{shape}"
            if key in known:
                pin = known[key]
                expected_text = left[1].replace(pin["native"], pin["rust"])
                marker = pin.get("before")
                if marker:
                    assert expected_text.count(marker) == 1, key
                    expected_text = expected_text.replace(marker, pin["rust_suffix"] + marker)
                else:
                    expected_text += pin["rust_suffix"]
                if (pin["reason"] and pin["issue"] and left[0] == pin["native_status"] and right[0] == pin["rust_status"]
                        and left[2] == right[2] and left[1].count(pin["native"]) == 1
                        and expected_text == right[1]):
                    used.add(key)
                    continue
            failures += 1
            print(state, command, shape, args, left[0], right[0])
            for stream, a, b in zip(("stdout", "stderr"), left[1:], right[1:]):
                if a != b:
                    print(stream, "".join(difflib.unified_diff(a.splitlines(True), b.splitlines(True), n=0))[:1200])
    if opt.report:
        opt.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    for key in sorted(known.keys() - used):
        print("Stale or changed known difference", key)
        failures += 1
    print("Known differences", sorted(used))
    print(dict(sorted(matched.items())), sum(matched.values()), "matched,", failures, "failed,", round(time.monotonic()-start, 2), "s")
    raise SystemExit(bool(failures))


if __name__ == "__main__":
    main()
