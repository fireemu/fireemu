"""Compare complete startup banners against fireemu v0.80.2."""

import argparse
import csv
import difflib
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import tempfile
import time

from fixed_ports import bind_fixed

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/cli_up_banner.tsv"


def options(root, row):
    args = ["up", "--project", "demo-x", "--owner-stdin", "--ready-file", "ready.json"]
    if row["Only"] != "all":
        args += ["--only", "auth,firestore,storage" if row["Only"] == "combined" else row["Only"]]
    for name in ("http", "auth", "firestore", "storage", "ui", "eventarc", "database", "pubsub"):
        args += [f"--{name}-port", "0"]
    with socket.socket() as hub, socket.socket() as logging:
        for name, sock in (("hub", hub), ("logging", logging)):
            port = row["Ports"]
            if port == "fixed":
                port = str(bind_fixed(sock))
            args += [f"--{name}-port", "0" if port == "zero" else port]
    if row["Config"] != "none":
        config = dict(schemaVersion=1, profile=row["Profile"], productionExact=row["Exact"] == "true")
        if row["Blocking"] == "production":
            config.update(daemon={"seed": 0}, functions={"authBlockingToken": "production"})
        if row["Rules"] == "present":
            for product, service in (("firestore", "cloud.firestore"), ("storage", "firebase.storage")):
                path = root / f"{product}.rules"
                path.write_text("rules_version = '2';\nservice " + service + " { match /{d=**} { allow read: if true; } }\n")
                config["rules" if product == "firestore" else "storage"] = {
                    "source" if product == "firestore" else "rules": str(path)}
        path = root / ("fireemu." + row["Config"])
        if path.suffix == ".json":
            path.write_text(json.dumps(config))
        else:
            path.write_text("".join(f"{key} = {json.dumps(value)}\n" if not isinstance(value, dict)
                                    else f"[{key}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in value.items())
                                    for key, value in config.items()))
        args += ["--config", str(path)]
    return args


def banner(binary, root, args, runner=None):
    ready = root / "ready.json"
    ready.unlink(missing_ok=True)
    env = os.environ.copy()
    if runner:
        env["FIREEMU_RUNNER_NODE"] = str(runner)
    with subprocess.Popen([binary, *args], cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as child:
        try:
            deadline = time.monotonic() + 15
            while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(.01)
            started = ready.exists()
            output, error = child.communicate(timeout=5)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
        if not started or child.returncode:
            raise RuntimeError(f"{binary} {args} failed ({child.returncode}): {error}")
    output = output.replace(str(root), "<dir>")
    output = re.sub(r"(?m)(?<=^fireemu up \(v)[^)\n]+", "<version>", output)
    # Preserve equality across endpoint URLs and environment hints.
    ports = {}
    def alias(match):
        return ports.setdefault(match[0], f"<port-{len(ports)}>")
    output = re.sub(r"(?<=127\.0\.0\.1:)[1-9]\d*\b", alias, output)
    output = re.sub(r"(?<=RS256 \(kid )[0-9a-f]{16}(?=\))", "<id>", output)
    output = re.sub(r"(?<=kid fireemu-app-check-)[0-9a-f]{16}(?=\))", "<id>", output)
    return re.sub(r"(?<=clock: )\d{4}-\d\d-\d\dT[\d:.]+Z(?= \(wall clock)", "<time>", output)


def boundary_cases(root, case, flags):
    config = {"schemaVersion": 1}
    if case == "pinned":
        config.update(daemon={"clockStart": "2026-08-29T12:01:00Z", "clock": "frozen"}, auth={"logActionCodes": False})
    elif case == "signing":
        config["auth"] = {"idTokenSigning": "session-rsa"}
    elif case == "blocking":
        # Explicit App Check makes its key ready before the banner on both implementations.
        config.update(profile="strict", functions={"authBlockingToken": "production"}, daemon={"seed": 0},
                      appCheck={"enabled": True, "debugTokens": "any"})
    elif case == "emulated":
        config.update(profile="strict", productionExact=True, functions={"authBlockingToken": "emulated"})
    elif case == "services":
        config["appCheck"] = {"enabled": True, "services": {"auth": "enforced"}}
    elif case == "following":
        config["daemon"] = {"clockStart": "2026-08-29T12:01:00Z", "clock": "realtime"}
    elif case == "appcheck":
        config["appCheck"] = {"enabled": True, "debugTokens": "any"}
    elif case == "disabled":
        config["rules"] = {"executionMode": "disabled"}
    elif case == "hosting":
        (root / "public").mkdir()
        (root / "firebase.json").write_text(json.dumps({"hosting": {"public": "public", "site": "demo-x"}}))
        flags.extend(["--firebase-json", "firebase.json", "--hosting-port", "0"])
        return
    elif case == "no-discovery":
        flags.append("--no-config-discovery")
        return
    elif case == "ui":
        flags[flags.index("--ui-port") + 1] = "auto"
        return
    elif case == "minimal":
        for name in ("--database-port", "--pubsub-port"):
            i = flags.index(name)
            del flags[i:i + 2]
        return
    elif case in ("quiet", "debug"):
        flags.extend(["--log-verbosity", case])
        return
    (root / "fireemu.json").write_text(json.dumps(config))


def implicit_key_snapshot(output):
    # Independent RSA searches can finish on either side of the banner snapshot.
    pattern = r"(?<=/v1/jwks \(kid )(fireemu-app-check-<id>|being generated in the background)(?=\)\n)"
    normalized, count = re.subn(pattern, "<implicit-key-state>", output)
    assert count == 1, "Missing or invalid implicit App Check key state"
    return normalized


def compare(row, expected, actual):
    if row.get("case") == "functions" or (row["Blocking"] == "production" and "case" not in row):
        expected = implicit_key_snapshot(expected)
        actual = implicit_key_snapshot(actual)
    if actual == expected:
        return True
    print(row, flush=True)
    print("".join(difflib.unified_diff(expected.splitlines(True), actual.splitlines(True), "Rust", "C", n=0)))
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--count", type=int)
    parser.add_argument("--seed", type=int, default=793)
    args = parser.parse_args()
    rows = list(csv.DictReader(TABLE.read_text().splitlines(), delimiter="\t"))
    known = json.loads((ROOT / "test/conformance/cli_up_banner_known_differences.json").read_text())
    for case in ("pinned", "blocking", "emulated", "appcheck", "disabled", "hosting", "no-discovery", "ui", "minimal", "quiet", "debug", "discovery"):
        rows.append(dict(rows[0], case=case))
    for case in ("signing", "services", "following"):
        rows.append(dict(rows[0], Only="auth", case=case))
    repo = Path(os.environ.get("FEMU_REFERENCE_REPO") or args.reference.resolve().parent.parent.parent).resolve()
    sdk = repo / "conformance/node_modules"
    if (sdk / "firebase-functions").is_dir():
        rows.append(dict(rows[0], case="functions"))
    rng = random.Random(args.seed)
    if args.count is not None:
        if args.count < 1:
            parser.error("--count must be positive")
        if args.count < len(rows):
            rows = rng.sample(rows, args.count)
        else:
            rows.extend(rng.choices(rows, k=args.count - len(rows)))
    failures = lines = 0
    for row in rows:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            flags = options(root, row)
            rust_runner = native_runner = None
            if row.get("case") == "functions":
                rust_runner = repo / "tools/runner-node/index.mjs"
                native_runner = ROOT / "tools/runner-node/femu_runner.mjs"
                fn = root / "functions"
                fn.mkdir()
                (fn / "node_modules").symlink_to(sdk, target_is_directory=True)
                (fn / "package.json").write_text('{"main":"index.js"}')
                (fn / "index.js").write_text("""
const {onRequest, onCall} = require("firebase-functions/v2/https");
exports.probe = onRequest((req, res) => res.end("ok"));
exports.call = onCall(() => 42);
""")
                flags.extend(["--functions", str(fn), "--functions-port", "0", "--tasks-port", "0"])
            elif "case" in row:
                boundary_cases(root, row["case"], flags)
            expected = banner(args.reference.resolve(), root, flags, rust_runner)
            actual = banner(args.native.resolve(), root, flags, native_runner)
            lines += len(expected.splitlines())
            failures += not compare(row, expected, actual)
    if known:
        raise AssertionError("Unused known difference")
    print(f"{len(rows)} rows, {lines} lines, known differences: {len(known)}, mismatches: {failures}")
    raise SystemExit(bool(failures))


if __name__ == "__main__":
    main()
