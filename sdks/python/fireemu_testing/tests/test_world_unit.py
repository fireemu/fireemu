"""Unit tests for fireemu_testing using a local mock daemon (no Rust binary required)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock
from pathlib import Path

from fireemu_testing import create_test_world

MOCK_DAEMON_SCRIPT = textwrap.dedent(
    """\
    import http.server
    import json
    import os
    import sys
    import threading
    import time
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
            elif self.path == "/v1/args":
                out = {"args": args}
            elif self.path == "/v1/slow":
                time.sleep(2)
                out = {"ok": True}
            elif self.path == "/v1/sessions/default":
                out = {"session": "default", "clock": {"clock": "2026-01-31T23:59:00Z"}}
            elif self.path.endswith(":awaitIdle"):
                # Hold the answer as the daemon does while work is outstanding.
                time.sleep(float(os.environ.get("MOCK_AWAIT_IDLE_HOLD_S", "0")))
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
        "pid": int(os.environ.get("MOCK_READY_PID", os.getpid())),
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
    def test_world_service_selection(self):
        from fireemu_testing import _world_services

        defaults = ("auth", "firestore", "storage")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "firebase.json")
            self.assertEqual(_world_services(None, None, tmp), defaults)
            self.assertEqual(_world_services(None, path, None), defaults)
            for invalid in (None, False, []):
                path.write_text(json.dumps({"emulators": {"hosting": {"port": 5000}, "database": invalid}}))
                self.assertEqual(_world_services(None, path, None), defaults)
            for content in ("{", "null", '{"emulators":["pubsub"]}'):
                path.write_text(content)
                self.assertEqual(_world_services(None, path, None), defaults)
            for hosting in ({"source": "."}, {}, [], True, {"public": ""}, {"public": True}, [{"public": "a"}, {"source": "."}]):
                path.write_text(json.dumps({"hosting": hosting, "emulators": {"hosting": {"port": 5000}}}))
                self.assertEqual(_world_services(None, path, None), defaults)
            for functions, expected in (({}, ("functions",)), ([], ()), (True, ())):
                path.write_text(json.dumps({"functions": functions, "emulators": {"functions": {}}}))
                self.assertEqual(_world_services(None, None, tmp), defaults + expected)
            path.write_text('{"hosting":{"public":"public"},"emulators":{"hosting":{}}}')
            self.assertEqual(_world_services(None, None, tmp), defaults + ("hosting",))
            extra = ("functions", "pubsub", "database", "hosting", "appcheck")
            path.write_text('{"emulators":{"functions":{},"pubsub":{}}}')
            self.assertEqual(_world_services(None, path, None), defaults + ("pubsub",))
            self.assertEqual(_world_services(None, None, tmp), defaults + ("pubsub",))
            path.write_text(json.dumps({"functions": [{}], "hosting": [{"public": "public"}], "emulators": dict.fromkeys((*extra, "ui", "auth"), {})}))
            self.assertEqual(_world_services(None, path, None), defaults + extra)
            self.assertEqual(_world_services(None, path.name, tmp), defaults + extra)
            self.assertEqual(_world_services([], path, None), ())
            self.assertEqual(_world_services(["auth"], path, None), ("auth",))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires FIFO")
    def test_fifo_config(self):
        from fireemu_testing import _world_services
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "firebase.json")
            os.mkfifo(path)
            self.assertEqual(_world_services(None, path, None), ("auth", "firestore", "storage"))

    def test_firebase_services(self):
        config = '{"hosting":{"public":"public"},"emulators":{"database":{},"pubsub":{},"hosting":{},"ui":{}}}'
        with tempfile.TemporaryDirectory() as tmp:
            binary = _write_mock_binary(Path(tmp))
            for content, options, expected in (
                (config, {"firebase_json": None, "no_config_discovery": True}, "auth,firestore,storage"),
                (config, {"firebase_json": None, "config_path": "custom.json"}, "auth,firestore,storage"),
                (config, {}, "auth,firestore,storage,pubsub,database,hosting"),
                (config, {"services": ("auth",)}, "auth"),
                ("{", {}, "auth,firestore,storage"),
            ):
                Path(tmp, "firebase.json").write_text(content)
                with create_test_world(binary_path=binary, cwd=tmp, firebase_json=options.pop("firebase_json", "firebase.json"), **options) as world:
                    args = world.control("GET", "/v1/args")["args"]
                    self.assertEqual(args[args.index("--only") + 1], expected)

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
                self.assertIn("/v1/sessions/default:awaitIdle", paths)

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

    def test_ready_pid_must_be_positive(self):
        # The daemon's pid is at least 1: a descriptor naming pid 0 or below is not ready, and
        # pid 1 is.
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = _write_mock_binary(Path(tmpdir))
            for pid in ("0", "-1"):
                with mock.patch.dict(os.environ, {"MOCK_READY_PID": pid}):
                    with self.assertRaises(TimeoutError, msg=pid):
                        create_test_world(
                            binary_path=mock_bin, services=("firestore",), startup_timeout_s=1.5
                        )
            with mock.patch.dict(os.environ, {"MOCK_READY_PID": "1"}):
                with create_test_world(binary_path=mock_bin, services=("firestore",)) as world:
                    self.assertEqual(world.descriptor["pid"], 1)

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


# The PICT table of M8 (24 rows generated by PICT over 7 factors, with 11 required rows seeded): config flag, firebase.json flag, discovery switch, working directory mode,
# fireemu.toml, fireemu.json and the clock option.
_DISCOVERY_TABLE = """\
none	none	no	private	absent	absent	unset
none	none	no	private	regular	absent	unset
none	none	no	private	absent	regular	unset
none	none	no	worldWritable	regular	absent	unset
none	none	no	private	worldWritable	absent	unset
none	none	no	private	directory	regular	unset
none	option	no	private	regular	absent	unset
none	none	extraFlag	private	regular	absent	unset
none	none	no	private	regular	absent	explicit
none	none	no	private	regular	absent	disabled
none	none	no	private	worldWritable	regular	unset
configOption	extraFlag	option	worldWritable	regular	worldWritable	explicit
extraConfigFlag	option	extraFlag	worldWritable	worldWritable	worldWritable	disabled
extraConfigFlag	option	option	worldWritable	directory	regular	explicit
none	extraFlag	option	private	absent	regular	disabled
extraConfigFlag	extraFlag	no	private	regular	worldWritable	unset
extraConfigFlag	extraFlag	extraFlag	worldWritable	absent	absent	explicit
configOption	none	option	private	absent	worldWritable	unset
configOption	extraFlag	extraFlag	worldWritable	directory	regular	disabled
configOption	option	no	private	regular	regular	disabled
configOption	extraFlag	option	private	worldWritable	absent	explicit
none	none	option	private	directory	worldWritable	disabled
extraConfigFlag	none	extraFlag	worldWritable	directory	absent	disabled
extraConfigFlag	option	no	private	absent	absent	explicit
"""


def _expected_discovery(config, firebase_json, no_discovery, workdir, toml, json_file) -> bool:
    """The rule of crates/fireemu/src/config_discovery.rs, written out independently."""
    if config != "none":
        return True
    if firebase_json != "none" or no_discovery != "no":
        return False
    if workdir == "worldWritable":
        return False
    toml_file = toml in ("regular", "worldWritable")
    json_regular = json_file in ("regular", "worldWritable")
    if toml_file and json_regular:
        return True  # ambiguous: the daemon refuses to start, so no default is added either
    if toml_file:
        return toml == "regular"
    if json_regular:
        return json_file == "regular"
    return False


def _table_rows() -> list[list[str]]:
    return [line.split("\t") for line in _DISCOVERY_TABLE.splitlines() if line]


class ConfigDiscoveryTests(unittest.TestCase):
    def _arrange(self, root: Path, workdir: str, toml: str, json_file: str) -> Path:
        cwd = root / "project"
        cwd.mkdir()
        for name, kind in (("fireemu.toml", toml), ("fireemu.json", json_file)):
            path = cwd / name
            if kind == "absent":
                continue
            if kind == "directory":
                path.mkdir()
                continue
            path.write_text("{}" if name.endswith(".json") else "", encoding="utf-8")
            path.chmod(0o666 if kind == "worldWritable" else 0o644)
        cwd.chmod({"worldWritable": 0o777, "groupWritable": 0o775}.get(workdir, 0o755))
        return cwd

    @unittest.skipUnless(os.name == "posix", "modes are only judged on Unix")
    def test_clock_start_default_follows_config_discovery(self):
        from fireemu_testing import DEFAULT_CLOCK_START, _clock_start_args

        for row in _table_rows():
            config, firebase_json, no_discovery, workdir, toml, json_file, clock = row
            with self.subTest(row=row), tempfile.TemporaryDirectory() as tmpdir:
                cwd = self._arrange(Path(tmpdir), workdir, toml, json_file)
                extra: list[str] = []
                if config == "extraConfigFlag":
                    extra += ["--config", "other.toml"]
                if firebase_json == "extraFlag":
                    extra += ["--firebase-json", "firebase.json"]
                if no_discovery == "extraFlag":
                    extra.append("--no-config-discovery")
                clock_value = {"unset": None, "explicit": "2030-06-01T00:00:00Z", "disabled": None}[clock]
                args = _clock_start_args(
                    clock_start=clock_value if clock != "unset" else DEFAULT_CLOCK_START,
                    clock_start_explicit=clock != "unset",
                    cwd=str(cwd),
                    config_path="cfg.toml" if config == "configOption" else None,
                    firebase_json="firebase.json" if firebase_json == "option" else None,
                    no_config_discovery=no_discovery == "option",
                    extra_args=extra,
                )
                if clock == "explicit":
                    expected = ["--clock-start", "2030-06-01T00:00:00Z"]
                elif clock == "disabled":
                    expected = []
                elif _expected_discovery(config, firebase_json, no_discovery, workdir, toml, json_file):
                    expected = []
                else:
                    expected = ["--clock-start", DEFAULT_CLOCK_START]
                self.assertEqual(args, expected)
                cwd.chmod(0o755)

    def test_trusted_owners_mirror_the_daemon(self):
        from fireemu_testing import _trusts_owner

        self.assertTrue(_trusts_owner(501, euid=501, sudo_uid=None))
        self.assertTrue(_trusts_owner(0, euid=501, sudo_uid=None))
        self.assertFalse(_trusts_owner(502, euid=501, sudo_uid=None))
        # SUDO_UID counts only when the effective user is root.
        self.assertFalse(_trusts_owner(502, euid=501, sudo_uid="502"))
        self.assertTrue(_trusts_owner(502, euid=0, sudo_uid="502"))
        self.assertTrue(_trusts_owner(502, euid=0, sudo_uid="+502"))
        self.assertTrue(_trusts_owner(502, euid=0, sudo_uid="0502"))
        self.assertFalse(_trusts_owner(502, euid=0, sudo_uid="503"))
        self.assertFalse(_trusts_owner(502, euid=0, sudo_uid="501"))
        self.assertFalse(_trusts_owner(502, euid=0, sudo_uid=None))
        for bad in ("", "abc", "-502", " 502", "502 ", "4294967798", "0x1f6", "5_02", "++502", "\uff15\uff10\uff12"):
            self.assertFalse(_trusts_owner(502, euid=0, sudo_uid=bad), bad)
        self.assertFalse(_trusts_owner(4294967295, euid=0, sudo_uid="4294967296"))
        self.assertTrue(_trusts_owner(4294967295, euid=0, sudo_uid="4294967295"))
        # Eleven digits never name a u32, even when the owner is given as the same number.
        self.assertFalse(_trusts_owner(10000000000, euid=0, sudo_uid="10000000000"))
        # Rust reads any number of leading zeros; Python's int() limit must not refuse them.
        self.assertTrue(_trusts_owner(502, euid=0, sudo_uid="0" * 4301 + "502"))
        self.assertTrue(_trusts_owner(502, euid=0, sudo_uid="+" + "0" * 4301 + "502"))
        self.assertFalse(_trusts_owner(502, euid=0, sudo_uid="1" + "0" * 4301 + "502"))

    @unittest.skipUnless(os.name == "posix", "modes are only judged on Unix")
    def test_discovery_near_misses(self):
        """Each input of the decision alone, next to the PICT table's pairwise rows."""
        from fireemu_testing import _discovers_project_config

        cases = [
            ("toml alone", "private", "regular", "absent", None, {}, True),
            ("json alone", "private", "absent", "regular", None, {}, True),
            ("world-writable json alone", "private", "absent", "worldWritable", None, {}, False),
            ("directory named fireemu.toml alone", "private", "directory", "absent", None, {}, False),
            ("toml others may execute", "private", "regular", "absent", 0o645, {}, True),
            ("group-writable toml", "private", "regular", "absent", 0o664, {}, True),
            ("group-writable working directory", "groupWritable", "regular", "absent", None, {}, True),
            ("toml with firebase_json", "private", "regular", "absent", None, {"firebase_json": "firebase.json"}, False),
            ("toml with no_config_discovery", "private", "regular", "absent", None, {"no_config_discovery": True}, False),
            ("toml with extra --firebase-json", "private", "regular", "absent", None, {"extra_args": ("--firebase-json", "f.json")}, False),
            ("toml with extra --no-config-discovery", "private", "regular", "absent", None, {"extra_args": ("--no-config-discovery",)}, False),
            ("toml with an unrelated extra flag", "private", "regular", "absent", None, {"extra_args": ("--log-verbosity", "debug")}, True),
            ("config_path without files", "worldWritable", "absent", "absent", None, {"config_path": "c.toml"}, True),
            ("extra --config without files", "worldWritable", "absent", "absent", None, {"extra_args": ("--config", "c.toml")}, True),
        ]
        for name, workdir, toml, json_file, toml_mode, options, expected in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmpdir:
                cwd = self._arrange(Path(tmpdir), workdir, toml, json_file)
                if toml_mode is not None:
                    (cwd / "fireemu.toml").chmod(toml_mode)
                kwargs = dict(config_path=None, firebase_json=None, no_config_discovery=False, extra_args=())
                kwargs.update(options)
                self.assertEqual(_discovers_project_config(str(cwd), **kwargs), expected)
                cwd.chmod(0o755)
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = str(Path(tmpdir) / "missing")
            self.assertFalse(
                _discovers_project_config(missing, config_path=None, firebase_json=None, no_config_discovery=False, extra_args=())
            )

    @unittest.skipUnless(os.name == "posix", "ownership is only judged on Unix")
    def test_sudo_uid_names_a_trusted_owner_under_root(self):
        import fireemu_testing
        from fireemu_testing import _discovers_project_config

        me = os.geteuid()
        if me == 0:
            self.skipTest("needs a non-root owner")
        kwargs = dict(config_path=None, firebase_json=None, no_config_discovery=False, extra_args=())
        with tempfile.TemporaryDirectory() as tmpdir:
            cwd = self._arrange(Path(tmpdir), "private", "regular", "absent")
            original_uid = fireemu_testing._effective_uid
            old_sudo = os.environ.get("SUDO_UID")
            fireemu_testing._effective_uid = lambda: 0
            try:
                os.environ["SUDO_UID"] = str(me)
                self.assertTrue(_discovers_project_config(str(cwd), **kwargs))
                os.environ["SUDO_UID"] = str(me + 1)
                self.assertFalse(_discovers_project_config(str(cwd), **kwargs))
            finally:
                fireemu_testing._effective_uid = original_uid
                if old_sudo is None:
                    os.environ.pop("SUDO_UID", None)
                else:
                    os.environ["SUDO_UID"] = old_sudo

    def test_discovery_uses_the_process_directory_without_cwd(self):
        from fireemu_testing import _discovers_project_config

        with tempfile.TemporaryDirectory() as tmpdir:
            cwd = self._arrange(Path(tmpdir), "private", "regular", "absent")
            previous = os.getcwd()
            os.chdir(cwd)
            try:
                self.assertTrue(
                    _discovers_project_config(None, config_path=None, firebase_json=None, no_config_discovery=False, extra_args=())
                )
            finally:
                os.chdir(previous)

    @unittest.skipUnless(os.name == "posix", "modes are only judged on Unix")
    def test_untrusted_owner_is_not_loaded(self):
        from fireemu_testing import _discovers_project_config
        import fireemu_testing

        if os.geteuid() == 0:
            self.skipTest("files root owns are always trusted")
        with tempfile.TemporaryDirectory() as tmpdir:
            cwd = self._arrange(Path(tmpdir), "private", "regular", "absent")
            kwargs = dict(config_path=None, firebase_json=None, no_config_discovery=False, extra_args=())
            self.assertTrue(_discovers_project_config(str(cwd), **kwargs))
            original = fireemu_testing._effective_uid
            fireemu_testing._effective_uid = lambda: os.stat(cwd).st_uid + 1
            try:
                self.assertFalse(_discovers_project_config(str(cwd), **kwargs))
            finally:
                fireemu_testing._effective_uid = original

    def test_discovered_config_suppresses_the_default_clock(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            mock_bin = _write_mock_binary(root)
            for has_toml in (False, True):
                cwd = root / f"project-{has_toml}"
                cwd.mkdir()
                cwd.chmod(0o755)
                if has_toml:
                    (cwd / "fireemu.toml").write_text('schemaVersion = 1\n\n[daemon]\nclockStart = "2030-06-01T00:00:00Z"\n', encoding="utf-8")
                with create_test_world(binary_path=mock_bin, services=("firestore",), cwd=cwd) as world:
                    args = world.control("GET", "/v1/args")["args"]
                    self.assertEqual("--clock-start" in args, not has_toml, args)
            # An explicit clock_start is passed whatever the daemon discovers.
            with create_test_world(
                binary_path=mock_bin, services=("firestore",), cwd=root / "project-True", clock_start="2031-01-01T00:00:00Z"
            ) as world:
                args = world.control("GET", "/v1/args")["args"]
                self.assertIn("2031-01-01T00:00:00Z", args)


    @unittest.skipUnless(os.name == "posix", "modes are only judged on Unix")
    def test_discovery_follows_the_daemons_open(self):
        from fireemu_testing import _discovers_project_config

        if os.geteuid() == 0:
            self.skipTest("needs a user that file modes restrict")
        kwargs = dict(config_path=None, firebase_json=None, no_config_discovery=False, extra_args=())
        with tempfile.TemporaryDirectory() as tmpdir:
            cwd = self._arrange(Path(tmpdir), "private", "regular", "absent")
            toml = cwd / "fireemu.toml"
            toml.chmod(0o000)
            try:
                # An unreadable candidate cannot be opened, so the daemon looks at the next one.
                self.assertFalse(_discovers_project_config(str(cwd), **kwargs))
                (cwd / "fireemu.json").write_text("{}", encoding="utf-8")
                self.assertTrue(_discovers_project_config(str(cwd), **kwargs))
            finally:
                toml.chmod(0o644)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_a_fifo_candidate_neither_blocks_nor_counts(self):
        from fireemu_testing import _discovers_project_config

        with tempfile.TemporaryDirectory() as tmpdir:
            cwd = self._arrange(Path(tmpdir), "private", "absent", "absent")
            os.mkfifo(cwd / "fireemu.toml", 0o644)
            # In a child process, so an open that blocks waiting for a writer fails the test.
            probe = (
                "import sys; from fireemu_testing import _discovers_project_config as d; "
                "sys.exit(3 if d(sys.argv[1], config_path=None, firebase_json=None, no_config_discovery=False, extra_args=()) else 0)"
            )
            package_root = str(Path(__file__).resolve().parents[1])
            env = dict(os.environ, PYTHONPATH=package_root + os.pathsep + os.environ.get("PYTHONPATH", ""))
            result = subprocess.run([sys.executable, "-c", probe, str(cwd)], env=env, timeout=20)
            self.assertEqual(result.returncode, 0, "a FIFO named fireemu.toml is not a configuration file")

    @unittest.skipUnless(os.name == "posix", "symbolic links need privileges on Windows")
    def test_discovery_resolves_cwd_like_the_operating_system(self):
        from fireemu_testing import _discovers_project_config

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            (base / "real" / "child").mkdir(parents=True)
            (base / "link").symlink_to(base / "real" / "child")
            (base / "real" / "fireemu.toml").write_text("schemaVersion = 1\n", encoding="utf-8")
            self.assertTrue(
                _discovers_project_config(
                    f"{base}/link/..", config_path=None, firebase_json=None, no_config_discovery=False, extra_args=()
                )
            )

    def test_config_options_skip_option_values(self):
        from fireemu_testing import _VALUE_OPTIONS, _config_options

        cases = [
            ((), (False, False)),
            (("--config", "c.toml"), (True, False)),
            (("--config=c.toml",), (True, False)),
            (("-c", "c.toml"), (True, False)),
            (("--firebase-json", "f.json"), (False, True)),
            (("--no-config-discovery",), (False, True)),
            (("--functions", "--no-config-discovery"), (False, False)),
            (("--only", "--config"), (False, False)),
            (("--firebase-json", "--config"), (False, True)),
            (("-P", "--firebase-json"), (False, False)),
            (("--log-verbosity", "debug", "--no-config-discovery"), (False, True)),
            (("--inspect-functions", "--no-config-discovery"), (False, True)),
            (("--only",), (False, False)),
            (("--auth-port", "9099"), (False, False)),
            (("script.sh",), (False, False)),
            (("a--config=b",), (False, False)),
        ]
        for args, expected in cases:
            self.assertEqual(_config_options(args), expected, args)
        # The options of parse_raw_options (crates/fireemu/src/main.rs) that take a required value.
        daemon_value_options = {
            "--allow-inherited-emulator-env",
            "--auth-port",
            "--clock-start",
            "--config",
            "--database-port",
            "--eventarc-port",
            "--firebase-json",
            "--firestore-port",
            "--functions",
            "--functions-port",
            "--hosting-port",
            "--http-port",
            "--hub-port",
            "--import",
            "--log-verbosity",
            "--logging-port",
            "--only",
            "--project",
            "-P",
            "--pubsub-port",
            "--ready-file",
            "--seed",
            "--seed-ready-file",
            "--storage-port",
            "--tasks-port",
            "--ui-port",
        }
        self.assertEqual(_VALUE_OPTIONS, daemon_value_options)
        for option in daemon_value_options - {"--firebase-json"}:
            self.assertEqual(_config_options((option, "--no-config-discovery"))[1], False, option)

    @unittest.skipUnless(os.name == "posix", "a removed working directory is a Unix case")
    def test_discovery_without_a_working_directory(self):
        from fireemu_testing import _discovers_project_config

        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            gone = Path(tmpdir) / "gone"
            gone.mkdir()
            os.chdir(gone)
            try:
                gone.rmdir()
                try:
                    os.getcwd()
                except OSError:
                    pass
                else:
                    self.skipTest("this platform still names a removed working directory")
                # The daemon finds nothing without a working directory (NoWorkingDirectory).
                self.assertFalse(
                    _discovers_project_config(None, config_path=None, firebase_json=None, no_config_discovery=False, extra_args=())
                )
            finally:
                os.chdir(previous)


class AwaitIdleTimeoutTests(unittest.TestCase):
    def test_request_timeout_covers_the_requested_wait(self):
        from fireemu_testing import _await_idle_request_timeout

        self.assertEqual(_await_idle_request_timeout(80.0, 0), 80.0)
        self.assertEqual(_await_idle_request_timeout(79.5, 75), 80.0)
        self.assertEqual(_await_idle_request_timeout(80.0, 75), 80.0)
        self.assertEqual(_await_idle_request_timeout(80.0, 76), 81.0)
        self.assertEqual(_await_idle_request_timeout(80.0, 120), 125.0)
        self.assertEqual(_await_idle_request_timeout(80.0, 600), 605.0)
        self.assertEqual(_await_idle_request_timeout(1.0, 3), 8.0)
        self.assertEqual(_await_idle_request_timeout(700.0, 600), 700.0)

    def test_await_idle_outlives_request_timeout(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = _write_mock_binary(Path(tmpdir))
            old = os.environ.get("MOCK_AWAIT_IDLE_HOLD_S")
            os.environ["MOCK_AWAIT_IDLE_HOLD_S"] = "2"
            try:
                with create_test_world(
                    binary_path=mock_bin,
                    services=("firestore",),
                    no_config_discovery=True,
                    request_timeout_s=1.0,
                    startup_timeout_s=30.0,
                ) as world:
                    # The daemon answers a little after its own timeoutSeconds; the request must outlast both.
                    self.assertTrue(world.await_idle(scope="all", timeout_seconds=1)["idle"])
                    sent = [c for c in world.control("GET", "/v1/calls")["calls"] if c["path"].endswith(":awaitIdle")]
                    self.assertEqual(sent[-1]["body"], {"scope": "all", "timeoutSeconds": 1})
                    # Every other control request keeps request_timeout_s.
                    with self.assertRaises(OSError):
                        world.control("GET", "/v1/slow")
            finally:
                if old is None:
                    os.environ.pop("MOCK_AWAIT_IDLE_HOLD_S", None)
                else:
                    os.environ["MOCK_AWAIT_IDLE_HOLD_S"] = old


class IdleFailureTests(unittest.TestCase):
    def test_session_reset_and_late_idle(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from fireemu_testing import TestWorld

        with mock.patch.object(TestWorld, "_start"):
            world = TestWorld(binary_path=sys.executable)
        self.addCleanup(world.dispose)
        world.endpoints["functions"] = mock.Mock()
        started, release = Event(), Event()
        responses = iter([(1, 2, 3), (2, 2, 0), (2, 3, 0), (2, 2, 1), (2, 3, 2), (1, 9, 9), (2, 3, 2), (3, 1, 0)])

        def respond(*args, **kwargs):
            epoch, dead, failed = next(responses)
            if failed == 1:
                started.set()
                self.assertTrue(release.wait(5))
            return {"status": {"epoch": epoch, "deadLettered": dead, "tasks": {"failedTotal": failed}}}

        with mock.patch.object(world, "_control", side_effect=respond), ThreadPoolExecutor(1) as pool:
            world.await_idle()
            world.await_idle(fail_on_error=True)
            with self.assertRaisesRegex(RuntimeError, "1 dead-lettered.*0 failed task"):
                world.await_idle(fail_on_error=True)
            late = pool.submit(world.await_idle, fail_on_error=True)
            try:
                self.assertTrue(started.wait(5))
                with self.assertRaisesRegex(RuntimeError, "0 dead-lettered.*2 failed task"):
                    world.await_idle(fail_on_error=True)
            finally:
                release.set()
            late.result()
            world.await_idle(fail_on_error=True)
            world.await_idle(fail_on_error=True)
            with self.assertRaisesRegex(RuntimeError, "1 dead-lettered"):
                world.await_idle(fail_on_error=True)

    def test_check_new_failures(self):
        from fireemu_testing import TestWorld

        with mock.patch.object(TestWorld, "_start"):
            world = TestWorld(binary_path=sys.executable)
        self.addCleanup(world.dispose)
        world.endpoints["functions"] = mock.Mock()
        status = {"runnerAlive": False, "restartPaused": False}
        with mock.patch.object(world, "_control", return_value={"idle": True, "status": status}):
            self.assertTrue(world.await_idle(fail_on_error=True)["idle"])
            status.update(restartPaused=True)
            self.assertTrue(world.await_idle()["idle"])
            status.update(deadLettered=1)
            with self.assertRaisesRegex(RuntimeError, "runner unavailable"):
                world.await_idle(fail_on_error=True)
            status.update(restartPaused=False)
            with self.assertRaisesRegex(RuntimeError, "1 dead-lettered"):
                world.await_idle(fail_on_error=True)
        baseline = {"deadLettered": 2, "tasks": {"failedTotal": 4}}
        with mock.patch.object(world, "_control", return_value={"idle": True}) as request:
            world.await_idle()
            world.await_idle(fail_on_error=False)
            self.assertEqual(request.call_count, 2)
            with self.assertRaises(TypeError):
                world.await_idle(fail_on_error=1)
            request.side_effect = [{"status": dict(baseline, epoch=1)}, {"status": dict(baseline, epoch=2)},
                                   {"status": {"deadLettered": 1, "tasks": {"failedTotal": 4}}},
                                   {"status": {"deadLettered": 1, "tasks": {"failedTotal": 3}}}, {"status": {"deadLettered": 0, "tasks": {"failedTotal": 0}}}]
            world.await_idle()
            for expected in ("0 dead-lettered.*4 failed task", "1 dead-lettered.*0 failed task", "0 dead-lettered.*3 failed task"):
                with self.assertRaisesRegex(RuntimeError, expected):
                    world.await_idle(fail_on_error=True)
            world.await_idle()
            world._has_baseline = True
            for reset in (lambda: None, world.reset_state, lambda: world.restore("saved")):
                request.side_effect = None
                reset()
                request.side_effect = [{"idle": True}, baseline]
                with self.assertRaisesRegex(RuntimeError, "2 dead-lettered.*4 failed task"):
                    world.await_idle(fail_on_error=True)
                request.side_effect = [{"idle": True, "status": baseline}]
                self.assertTrue(world.await_idle(fail_on_error=True)["idle"])
                request.side_effect = [{"idle": True, "status": {"deadLettered": None, "tasks": None}}]
                self.assertTrue(world.await_idle(fail_on_error=True)["idle"])
                request.side_effect = [{"deadLettered": 3}, baseline]
                with self.assertRaisesRegex(RuntimeError, "1 dead-lettered"):
                    world.await_idle(fail_on_error=True)
                request.side_effect = [{"status": {"tasks": {"failedTotal": 5}}}]
                with self.assertRaisesRegex(RuntimeError, "1 failed task"):
                    world.await_idle(fail_on_error=True)


if __name__ == "__main__":
    unittest.main()
