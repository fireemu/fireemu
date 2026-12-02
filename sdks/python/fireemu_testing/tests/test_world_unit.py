"""Unit tests for fireemu_testing using a local mock daemon (no Rust binary required)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from fireemu_testing import create_test_world

MOCK_DAEMON_SCRIPT = textwrap.dedent(
    """\
    import http.server
    import json
    import os
    import sys
    import threading
    from pathlib import Path

    args = sys.argv[1:]
    ready_file = Path(args[args.index("--ready-file") + 1])
    calls = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def _handle(self, method):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw.decode("utf-8")) if raw else None
            calls.append({"method": method, "path": self.path, "body": body})
            if self.path == "/v1/calls":
                out = {"calls": calls}
            elif self.path == "/v1/sessions/default":
                out = {"session": "default", "clock": {"clock": "2026-01-31T23:59:00Z"}}
            elif self.path.endswith(":awaitIdle"):
                out = {"idle": True, "scope": (body or {}).get("scope", "runnable")}
            else:
                out = {"ok": True}
            encoded = json.dumps(out).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_DELETE(self):
            self._handle("DELETE")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    descriptor = {
        "schemaVersion": 1,
        "pid": os.getpid(),
        "projectId": "demo-mock",
        "controlUrl": f"http://127.0.0.1:{port}",
        "controlToken": "mock-token",
        "environment": {
            "FIRESTORE_EMULATOR_HOST": "127.0.0.1:18080",
            "GCLOUD_PROJECT": "demo-mock",
        },
    }
    ready_file.write_text(json.dumps(descriptor), encoding="utf-8")
    # Block until owner closes stdin
    sys.stdin.read()
    server.shutdown()
    """
)


def _write_mock_binary(tmp: Path) -> Path:
    script = tmp / "mock_fireemu.py"
    script.write_text(MOCK_DAEMON_SCRIPT, encoding="utf-8")
    wrapper = tmp / "fireemu"
    wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} {script} \"$@\"\n", encoding="utf-8")
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    return wrapper


class PythonTestWorldUnitTests(unittest.TestCase):
    def test_clock_start_rebaseline_idle_run_and_apply_env(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = _write_mock_binary(Path(tmpdir))
            with create_test_world(
                binary_path=mock_bin,
                project_id="demo-mock",
                services=("firestore",),
                clock_start="2026-01-31T23:59:00Z",
                no_config_discovery=True,
            ) as world:
                self.assertEqual(world.endpoints["firestore"].port, 18080)
                world.rebaseline()
                settled = world.clock.advance_and_settle(60_000, run_timers=True, timer_budget=10)
                self.assertTrue(settled["idle"]["idle"])

                proc = world.run([sys.executable, "-c", "import os; print(os.environ['FIRESTORE_EMULATOR_HOST'])"])
                self.assertEqual(proc.stdout.strip(), "127.0.0.1:18080")

                # FF-2: outer emulator routes are scrubbed from child & apply_env, ordinary vars preserved
                old_auth = os.environ.get("FIREBASE_AUTH_EMULATOR_HOST")
                old_app = os.environ.get("APP_CUSTOM_SETTING")
                os.environ["FIREBASE_AUTH_EMULATOR_HOST"] = "127.0.0.1:19099"
                os.environ["APP_CUSTOM_SETTING"] = "keep-me"
                try:
                    # Passing full os.environ copy with stale FIRESTORE_EMULATOR_HOST must not override world route
                    caller_env = dict(os.environ)
                    caller_env["FIRESTORE_EMULATOR_HOST"] = "127.0.0.1:19999"
                    caller_env["CALLER_EXTRA"] = "yes"
                    proc2 = world.run(
                        [
                            sys.executable,
                            "-c",
                            "import json, os; print(json.dumps({k: os.environ.get(k) for k in ('FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','APP_CUSTOM_SETTING','CALLER_EXTRA')}))",
                        ],
                        env=caller_env,
                    )
                    seen = json.loads(proc2.stdout)
                    self.assertEqual(seen["FIRESTORE_EMULATOR_HOST"], "127.0.0.1:18080")
                    self.assertIsNone(seen["FIREBASE_AUTH_EMULATOR_HOST"])
                    self.assertEqual(seen["APP_CUSTOM_SETTING"], "keep-me")
                    self.assertEqual(seen["CALLER_EXTRA"], "yes")

                    before = os.environ.get("FIRESTORE_EMULATOR_HOST")
                    with world.apply_env():
                        self.assertEqual(os.environ.get("FIRESTORE_EMULATOR_HOST"), "127.0.0.1:18080")
                        self.assertIsNone(os.environ.get("FIREBASE_AUTH_EMULATOR_HOST"))
                        self.assertEqual(os.environ.get("APP_CUSTOM_SETTING"), "keep-me")
                    self.assertEqual(os.environ.get("FIRESTORE_EMULATOR_HOST"), before)
                    self.assertEqual(os.environ.get("FIREBASE_AUTH_EMULATOR_HOST"), "127.0.0.1:19099")
                finally:
                    if old_auth is None:
                        os.environ.pop("FIREBASE_AUTH_EMULATOR_HOST", None)
                    else:
                        os.environ["FIREBASE_AUTH_EMULATOR_HOST"] = old_auth
                    if old_app is None:
                        os.environ.pop("APP_CUSTOM_SETTING", None)
                    else:
                        os.environ["APP_CUSTOM_SETTING"] = old_app

                recorded = world.control("GET", "/v1/calls")["calls"]
                paths = [c["path"] for c in recorded]
                self.assertIn("/v1/sessions/default/clock:runDue", paths)
                self.assertIn("/v1/sessions/default/functions:awaitIdle", paths)

    def test_launcher_child_pid_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            mock_bin = _write_mock_binary(tmp)
            launcher = tmp / "launcher"
            # Non-exec wrapper mimics npm launcher where launcher PID != daemon PID
            launcher.write_text(f"#!/bin/sh\n{mock_bin} \"$@\"\n", encoding="utf-8")
            launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR)
            with create_test_world(binary_path=launcher, services=("firestore",)) as world:
                self.assertEqual(world.endpoints["firestore"].port, 18080)

    def test_validation_guards_and_boundaries(self):
        from fireemu_testing import _parse_endpoint

        self.assertEqual(_parse_endpoint("https://example.com").port, 443)
        self.assertEqual(_parse_endpoint("http://example.com").port, 80)

        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = _write_mock_binary(Path(tmpdir))
            with create_test_world(binary_path=mock_bin) as world:
                cp = world.checkpoint("snap-1")
                self.assertEqual(cp, "snap-1")
                world.restore(cp)
                world.delete_checkpoint(cp)

                with self.assertRaises(ValueError):
                    world.checkpoint("__fireemu_baseline__")
                with self.assertRaises(ValueError):
                    world.delete_checkpoint("__fireemu_baseline__")
                with self.assertRaises(ValueError):
                    world.clock.run_due(0)
                world.clock.run_due(1)
                world.clock.run_due(10000)
                with self.assertRaises(ValueError):
                    world.clock.run_due(10001)
                with self.assertRaises(ValueError):
                    world.await_idle(scope="invalid")
                with self.assertRaises(ValueError):
                    world.await_idle(timeout_seconds=-1)
                world.await_idle(timeout_seconds=0)
                world.await_idle(timeout_seconds=600)
                with self.assertRaises(ValueError):
                    world.await_idle(timeout_seconds=601)
                with self.assertRaises(ValueError):
                    world.control("GET", "http://evil.example/x")


if __name__ == "__main__":
    unittest.main()
