#!/usr/bin/env python3
"""Compare Hosting validation, plan reasons and actual listeners."""
import csv
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from fixed_ports import free_port

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/hosting-config.tsv"


def configuration(defect, form):
    emulators = {name: {"port": free_port()} for name in
                 "firestore hosting auth storage hub logging ui eventarc tasks".split()}
    site = {"public": "public"}
    if form == "array" and defect not in ("unnamed", "target"):
        site["site"] = "web"
    if defect == "absent":
        del site["public"]
    elif defect in ("number", "file", "empty", "missing"):
        site["public"] = dict(number=1, file="firebase.json", empty="", missing="missing")[defect]
    elif defect in ("rewrites", "redirects", "headers"):
        site[defect] = {}
    elif defect in ("rule", "regex"):
        site["rewrites"] = [1 if defect == "rule" else {"regex": "a{bad}"}]
    elif defect in ("target", "both"):
        site["target"] = "web"
        if defect == "both":
            site["site"] = "web"
    elif defect in ("host", "port"):
        emulators["hosting"][defect] = 42 if defect == "host" else 65536
    section = [site] if form == "array" else site
    return {"hosting": {"string": "bad", "emptyArray": []}.get(defect, section), "emulators": emulators}


def listening(port):
    with socket.socket() as sock:
        return port <= 65535 and sock.connect_ex(("127.0.0.1", port)) == 0


def hosting_lines(lines):
    """What a command prints about Hosting, with the lines of a reason that has several."""
    found, inside = [], False
    for line in lines:
        starts = line.strip().startswith(("skipped: hosting:", "hosting  "))
        inside = starts or inside and line.startswith(("    ", "error: "))
        if inside:
            found.append(line.rstrip())
    return found


def run(binary, root, row, config):
    command = row["Command"]
    args = dict(up=["up", "--ready-file", "ready"], plan=["up", "--plan"], lint=["config", "lint"], show=["config", "show"], capabilities=["capabilities"])[command]
    only = dict(default="", hosting="hosting", mixed="hosting,firestore", others="firestore")[row["Selection"]]
    if only:
        args.extend(["--only", only])
    ready = root / "ready"
    ready.unlink(missing_ok=True)
    with (root / "out").open("w+") as out, (root / "err").open("w+") as err:
        child = subprocess.Popen([binary, *args, "--firebase-json", "firebase.json"], cwd=root,
                                 env={**os.environ, "TMPDIR": str(root)}, stdout=out, stderr=err)
        try:
            deadline = time.monotonic() + 20
            while child.poll() is None and not ready.exists():
                if time.monotonic() > deadline:
                    raise TimeoutError((binary, row))
                time.sleep(.015)
            state = json.loads(ready.read_text()) if ready.exists() else {}
            announced = urlsplit(state.get("hostingUrl") or "").port
            port = announced or config["emulators"]["hosting"]["port"]
            ports = listening(port), listening(config["emulators"]["firestore"]["port"])
            if row["Defect"] == "empty" and ports[0]:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", "/marker.txt")
                    assert conn.getresponse().read() == b"served from the project directory"
                finally:
                    conn.close()
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        err.seek(0)
        out.seek(0)
        errors = [line.rstrip() for line in err if "hosting" in line.lower() or line.startswith(("error:", "    "))]
        reasons = hosting_lines(out)
        return child.returncode, errors, reasons, ports


# The reference reads patterns with Rust's regex crate and production with RE2, which C has. Where the two judge or word
# a pattern differently, the lines that C prints are pinned here.
PATTERNS = {
    "a(b)c": None, "[(": None, "(a(b": None, "(a)(b": None, "a)": None, "[a": None, "(": None, "[a](b": None, "\\(a(": None,
    "[\\](": None, "\u3042a{bad}": None, "a{2": None, "{2}": None, "(abc": None, "a{2,x}": None,
    "\\p{L}+": None, "\\P{Lu}{2}": None, "\\x{41}": None, "[\\p{L}]a": None, "\\d{2}": None, "\\p{L}{bad}": None,
    "a**": ["a**", "^^^", "error: invalid regular expression"],
    "(abc)++": ["(abc)++", "^^^^^^^", "error: invalid regular expression"],
    "(?=a)": ["(?=a)", "^^^^^", "error: invalid regular expression"],
    # The engine has the general categories but not the names of scripts, which RE2 knows.
    "\\p{Greek}+": ["\\p{Greek}+", "^^^^^^^^^^", "error: invalid regular expression"],
    "[]a": ["[]a", "^", "error: unclosed character class"],
    "a\tb\n{bad}": ["a\\tb\\n{bad}", "error: repetition quantifier expects a valid decimal"],
    "\x1b[31m(": ["\\u{1b}[31m(", "error: unclosed character class"],
    "\u3042" * 300 + "(": ["\u3042" * 65 + "...", "error: unclosed group"],
}


def lint(binary, root, config):
    (root / "firebase.json").write_text(json.dumps(config))
    done = subprocess.run([binary, "config", "lint", "--only", "hosting", "--firebase-json", "firebase.json"], cwd=root,
                          capture_output=True, text=True, timeout=20)
    return done.returncode, done.stderr.splitlines()


def compare_patterns(native, reference, root):
    failures = 0
    for pattern, pinned in PATTERNS.items():
        config = {"hosting": {"public": "public", "rewrites": [{"regex": pattern}]}}
        answer = lint(native, root, config)
        if pinned:
            lines = [answer[1][0], *(line.strip() for line in answer[1][1:])]
            expected = 1, ["error: hosting regex: regex parse error:", *pinned]
            answer = answer[0], lines
        else:
            expected = lint(reference, root, config)
        if answer != expected:
            print(repr(pattern), answer, expected, flush=True)
            failures += 1
    return failures


def check_untrusted_text(native, root):
    """Text of the file reaches the terminal escaped and cannot add a line of its own."""
    forged = "\x1b[31m\nerror: forged"
    sections = [{"hosting: " + forged: {}}, {"hosting": {"public": "public", "target": forged}},
                {"hosting": {"public": "public", "rewrites": [{"regex": forged + "("}]}},
                {"hosting": {"public": "public"}, "emulators": {"hosting": {"host": forged}}}]
    for section in sections:
        (root / "firebase.json").write_text(json.dumps(section))
        for command in (["up"], ["up", "--plan"], ["config", "lint"], ["config", "show"]):
            # An import directory that does not exist ends `up` after the configuration is read.
            extra = ["--import", "no-such-directory"] if command == ["up"] else []
            done = subprocess.run([native, *command, "--firebase-json", "firebase.json", *extra], cwd=root,
                                  capture_output=True, text=True, timeout=20)
            shown = done.stdout + done.stderr
            assert "\x1b" not in shown and "\nerror: forged" not in shown, (section, command, shown)
    long_target = {"hosting": {"public": "public", "target": "t" * 600}}
    status, lines = lint(native, root, long_target)
    assert status == 1 and lines[-1].endswith("<site>"), lines


def main():
    binaries = [Path(name).resolve() for name in sys.argv[1:]]
    assert len(binaries) == 2
    failures = 0
    with TABLE.open() as table, tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "public").mkdir()
        (root / "marker.txt").write_text("served from the project directory")
        for count, row in enumerate(csv.DictReader(table, delimiter="\t"), 1):
            config = configuration(row["Defect"], row["Form"])
            (root / "firebase.json").write_text(json.dumps(config))
            native, reference = [run(binary, root, row, config) for binary in binaries]
            if native != reference:
                print(row, native, reference, flush=True)
                failures += 1
        failures += compare_patterns(*binaries, root)
        check_untrusted_text(binaries[0], root)
    print(f"Hosting configuration: {count} rows and {len(PATTERNS)} patterns, {failures} differences")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
