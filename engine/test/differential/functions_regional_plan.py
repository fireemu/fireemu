"""Check configured regional identities and the environment passed to the runner."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

RUNNER = """
import fs from "node:fs";
const manifest = JSON.parse(fs.readFileSync("manifest.json"));
manifest.functions.reverse();
const frame = JSON.stringify({type:"isolation:discovery", httpPort:1234, manifest});
process.stdout.write(frame.length + "\\n" + frame);
let buf = "";
process.stdin.setEncoding("utf8").on("data", chunk => {
  buf += chunk;
  while (buf.includes("\\n")) {
    const start = buf.indexOf("\\n") + 1, end = start + Number(buf.slice(0, start));
    if (buf.length < end) return;
    const msg = JSON.parse(buf.slice(start, end));
    buf = buf.slice(end);
    if (msg.type === "isolation:plan") {
      fs.writeFileSync("observed.json", JSON.stringify([
        process.env.FIREBASE_DATABASE_EMULATOR_HOST, JSON.parse(process.env.FIREBASE_CONFIG).databaseURL,
        msg.functions.map(f => [f.region, f.secrets])
      ]));
      process.exit(0);
    }
  }
});
"""


def check(binary, host):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "mock.mjs").write_text(RUNNER)
        if host:
            (root / ".env").write_text(f"FIREBASE_DATABASE_EMULATOR_HOST={host}\n")
        entries = [{"name": "echo", "generation": 2, "trigger": {"type": "http", "callable": False},
                    "platformOptions": {"secrets": ["WEST"]}},
                   {"name": "echo", "region": "us-east1", "generation": 2, "trigger": {"type": "http", "callable": True},
                    "platformOptions": {"secrets": ["EAST"]}}]
        (root / "manifest.json").write_text(json.dumps({"functions": entries}))
        (root / "settings.json").write_text(json.dumps({"schemaVersion": 1, "appCheck": {"enabled": False},
            "functions": {"source": ".", "manifest": "manifest.json", "isolation": "function"}}))
        # The fixture stops after reading the plan, before the daemon becomes ready.
        env = {"PATH": os.environ["PATH"], "HOME": str(Path.home())}
        if shutil.which("volta"):
            env["FIREEMU_NODE"] = subprocess.check_output(["volta", "which", "node"], text=True, timeout=5).strip()
        command = [binary, "up", "--only", "functions", "--project", "demo-test", "--config",
                   "settings.json", "--runner-script", str(root / "mock.mjs"), "--http-port", "0",
                   "--functions-port", "0"]
        with subprocess.Popen(command, cwd=root, env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                _, stderr = process.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
        observed = root / "observed.json"
        assert observed.exists(), stderr
        expected = host or "127.0.0.1:1"
        assert json.loads(observed.read_text()) == [expected, f"http://{expected}/?ns=demo-test-default-rtdb",
                                                    [["us-central1", ["WEST"]], ["us-east1", ["EAST"]]]]


if __name__ == "__main__":
    for value in ("127.0.0.1:9000", None):
        check(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "build/femu_cli", value)
