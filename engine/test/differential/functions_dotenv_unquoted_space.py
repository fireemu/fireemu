"""Compare synthetic dotenv values through a public Node HTTPS function."""

import argparse
from collections import defaultdict
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "demo-dotenv-space"
ENV_FILES = {"Base": ".env", "Project": f".env.{PROJECT}", "Local": ".env.local"}
PADDING = {"Ascii": " \t", "NoBreak": "\u00a0", "EmSpace": "\u2003", "Ideographic": "\u3000",
           "AllMultibyte": "\u0085\u00a0\u1680" + "".join(map(chr, range(0x2000, 0x200B))) +
           "\u2028\u2029\u202f\u205f\u3000", "ZeroWidth": "\u200b"}


def value(case):
    padding = PADDING[case["Padding"]]
    whitespace = " \t" + PADDING["AllMultibyte"][1:]
    left, right = padding.lstrip(whitespace), padding.rstrip(whitespace)
    form = case["Form"]
    if form == "Quoted":
        return f'"{padding}ok{padding}" # ignored', f"{padding}ok{padding}"
    if form == "LeadingQuote":
        expected = "ok" if not left else f'{left}"ok"{right}'
        return f'{padding}"ok"{padding} # ignored', expected
    if form == "Internal":
        return f"{padding}one{padding}two{padding}", f"{left}one{padding}two{right}"
    if form == "Blank":
        return f"{padding} # ignored", left.rstrip(whitespace)
    comment = " # ignored" if form == "Comment" else ""
    return f"{padding}ok{padding}{comment}", f"{left}ok{right}"


def invoke(root, binary, reference, modules, portctl, profile, env_file, rows):
    source = root / "codebase"
    source.mkdir(parents=True)
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    config = source / "settings.json"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile.lower(), "appCheck": {"enabled": False},
        "functions": {"source": "."},
    }))
    (source / "package.json").write_text('{"name":"dotenv-fixture","main":"index.cjs"}')
    keys = [f"FIXTURE_VALUE_{n}" for n, _ in rows]
    (source / ENV_FILES[env_file]).write_text(
        "".join(f"{key}={value(case)[0]}\n" for key, (_, case) in zip(keys, rows)), encoding="utf-8")
    (source / "index.cjs").write_text(f"""
const {{onRequest}} = require("firebase-functions/v2/https");
const keys = {json.dumps(keys)};
exports.readValues = onRequest((req, res) => {{
  res.json(Object.fromEntries(keys.map((key) => [key, process.env[key]])));
}});
""")
    ready = root / "ready.json"
    argv = [str(binary), "up", "--only", "functions", "--project", PROJECT, "--http-port", "0",
            "--firestore-port", "0", "--functions-port", "$PORT", "--tasks-port", "0", "--ui-port", "0",
            "--owner-stdin", "--config", str(config), "--ready-file", str(ready)]
    if reference:
        argv += ["--eventarc-port", "0", "--hub-port", "0", "--logging-port", "0"]
    else:
        argv += ["--runner-script", str(ROOT / "tools/runner-node/femu_runner.mjs")]
    launcher = ("import os,sys; args=[os.environ['PORT'] if a=='$PORT' else a for a in sys.argv[1:]];"
                "os.execv(args[0],args)")
    argv = [sys.executable, str(portctl), "run", "--service", "functions-dotenv-space", "--range",
            "24500-24699", "--random", "--", sys.executable, "-c", launcher, *argv]
    log = root / "daemon.log"
    env = os.environ.copy()
    if reference:
        env.setdefault("FIREEMU_RUNNER_NODE", str(modules.parent.parent / "tools/runner-node/index.mjs"))
    else:
        env.pop("FIREEMU_RUNNER_NODE", None)
    with log.open("wb") as diagnostic:
        child = subprocess.Popen(argv, env=env, cwd=source, stdin=subprocess.PIPE, stdout=diagnostic,
                                 stderr=subprocess.STDOUT)
        try:
            limit = time.monotonic() + 20
            while not ready.exists():
                if child.poll() is not None or time.monotonic() >= limit:
                    raise AssertionError(log.read_text())
                time.sleep(0.05)
            address = json.loads(ready.read_text())["environment"]["FIREEMU_FUNCTIONS_HOST"]
            assert address.startswith("127.0.0.1:"), address
            with urlopen(f"http://{address}/{PROJECT}/us-central1/readValues", timeout=10) as response:
                assert response.status == 200
                result = json.load(response)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
        if child.returncode != 0 or ready.exists():
            raise AssertionError(log.read_text())
    return [result[key] for key in keys]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--node-modules", type=Path, required=True)
    parser.add_argument("--portctl", type=Path, required=True)
    parser.add_argument("--required-cases", action="store_true", help="Run the mandatory PICT cases")
    args = parser.parse_args()
    pins = json.loads(Path(__file__).with_name("functions_dotenv_known_differences.json").read_text())
    groups = defaultdict(list)
    suffix = ".seed.tsv" if args.required_cases else ".tsv"
    with (ROOT / "verification/pict" / f"functions-dotenv-unquoted-space{suffix}").open() as matrix:
        rows = list(csv.DictReader(matrix, delimiter="\t"))
        for number, case in enumerate(rows, 1):
            groups[case["Profile"], case["File"]].append((number, case))
    with tempfile.TemporaryDirectory(prefix="functions-dotenv-space-") as scratch:
        root = Path(scratch)
        observed = []
        fixtures = ["FOO=" + value(case)[0] + "\n" for case in rows]
        expected = subprocess.check_output(
            ["node", ROOT / "tools/schedule/env.cjs", args.node_modules.resolve().parent.parent],
            input=json.dumps(fixtures), text=True).splitlines()
        assert len(expected) == len(rows)
        for index, ((profile, env_file), cases) in enumerate(groups.items()):
            reference, native = [
                invoke(root / f"run-{index}-{slot}", binary.resolve(), slot == 0, args.node_modules.resolve(),
                       args.portctl.resolve(), profile, env_file, cases)
                for slot, binary in enumerate((args.reference, args.native))
            ]
            assert len(cases) == len(reference) == len(native)
            for (number, case), rust, c in zip(cases, reference, native):
                assert rust == value(case)[1], (case, rust)
                assert expected[number - 1] == "OK\tFOO=" + c.encode().hex(), case
                if c != rust:
                    observed.append(case)
    pinned = [item["case"] for item in pins if item["case"] in rows]
    if any(not item["reason"].strip() for item in pins) or (not args.required_cases and len(pinned) != len(pins)):
        raise SystemExit("Invalid or stale dotenv difference")
    if sorted(observed, key=rows.index) != sorted(pinned, key=rows.index):
        raise SystemExit("Unexpected or stale Rust dotenv differences")
    print(f"Functions dotenv: {len(rows)} CLI matches, {len(observed)} known Rust differences")
    return False


if __name__ == "__main__":
    raise SystemExit(main())
