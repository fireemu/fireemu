"""Unit tests of the bundled Python runner (tools/runner-python/fireemu_runner).

    python3 -B test/test_python_runner.py        (from engine/, part of `make test`)

The source supervision tests need only the standard library. The Auth trigger tests need `firebase-functions` 0.7.0 or later,
the first release with `on_user_created` and `on_user_deleted`, and are skipped without it.
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import tracemalloc
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "runner-python"))
os.environ.setdefault("GCLOUD_PROJECT", "demo-proj")

from fireemu_runner import diagnostics, framing, reload  # noqa: E402

try:
    from firebase_functions import identity_fn, options

    AUTH_EVENTS = hasattr(identity_fn, "on_user_created")
except ImportError:
    AUTH_EVENTS = False


class DiscoveryTimeout(unittest.TestCase):
    def test_timeout_seconds(self):
        with patch.dict(os.environ):
            os.environ.pop("FUNCTIONS_DISCOVERY_TIMEOUT", None)
            self.assertEqual(reload._discovery_timeout(), 15.0)
            for value, seconds in [("", 15), ("0", 15), ("01", 15), ("-1", 15), ("abc", 15), ("123ms", 15),
                                   ("4294967296", 15), ("9" * 5000, 15), ("1\n", 15), ("1\r", 15), ("1\r\n", 15),
                                   ("1 ", 15), ("1", 1), ("60", 60), ("600", 600), ("9999", 600),
                                   ("4294967295", 600)]:
                os.environ["FUNCTIONS_DISCOVERY_TIMEOUT"] = value
                self.assertEqual(reload._discovery_timeout(), seconds, value)


class ClockDeadlines(unittest.TestCase):
    def test_grpc_deadlines(self):
        import time
        from fireemu_runner.clock import RuntimeClock

        real = time.time
        clock = RuntimeClock({"date": "virtual"})
        self.addCleanup(clock.uninstall)
        for lazy in (False, True):
            if lazy:
                clock.install()
            deadlines = []
            for name in ("grpc._channel", "grpc.aio._utils"):
                namespace = {"__name__": name}
                exec("import time\ndef deadline(timeout): return time.time() + timeout", namespace)
                deadlines.append(namespace["deadline"])
            try:
                from grpc._channel import _deadline
                from grpc.aio._utils import _timeout_to_deadline
                deadlines.extend((_deadline, _timeout_to_deadline))
            except ImportError:
                pass
            clock.install()
            for instant in (1577836800, int(real()), 4102444800):
                clock.update({"revision": 1, "instantNanos": instant * 10**9})
                self.assertEqual(time.time(), instant)
                self.assertEqual(eval("time.time()", {"time": time}), instant)
                self.assertEqual(time.time_ns(), instant * 10**9)
                for deadline in deadlines:
                    before = real()
                    value = deadline(10)
                    self.assertLessEqual(before + 10, value)
                    self.assertLessEqual(value, real() + 10)
            clock.uninstall()
            self.assertIs(time.time, real)


@unittest.skipUnless(AUTH_EVENTS, "requires the Functions SDK")
class DiscoveryRequirements(unittest.TestCase):
    def test_required(self):
        from firebase_functions import params
        from fireemu_runner.main import validate_params
        from unittest.mock import patch

        with patch.dict(params._params), patch.dict(os.environ):
            for index, kind in enumerate((params.StringParam, params.IntParam, getattr(params, "FloatParam", None) or params._FloatParam, params.BoolParam, params.ListParam)):
                kind(f"REQUIRED_{index}")
            params.SecretParam("LOCAL_KEY")
            params.BoolParam("DEFAULT_BOOL", default=False)
            params.IntParam("DEFAULT_INT", default=0)
            with self.assertRaises(ValueError) as failure:
                validate_params({})
            for key in ("REQUIRED_0", "REQUIRED_1", "REQUIRED_2", "REQUIRED_3", "REQUIRED_4", "LOCAL_KEY", ".env", ".secret.local"):
                self.assertIn(key, str(failure.exception))
            os.environ.update({f"REQUIRED_{i}": "1" for i in range(5)})
            validate_params({"LOCAL_KEY": "local"})

    def test_missing_values_abort_discovery(self):
        runner = Path(__file__).resolve().parents[1] / "tools/runner-python/runner.py"
        with tempfile.TemporaryDirectory() as source:
            Path(source, "main.py").write_text(
                'from firebase_functions import https_fn, params\n'
                'bucket = params.StringParam("NEEDED_BUCKET")\n'
                'key = params.SecretParam("NEEDED_KEY")\n'
                '@https_fn.on_request(secrets=["STRING_KEY"])\n'
                'def echo(req): return https_fn.Response("ok")\n'
            )
            result = subprocess.run([sys.executable, "-B", str(runner), "--source", source],
                                    env={"GCLOUD_PROJECT": "demo-test", "PYTHONPATH": source, "PATH": os.environ["PATH"]},
                                    input=b"", capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, b"")
            for key in (b"NEEDED_BUCKET", b"NEEDED_KEY", b"STRING_KEY", b".env", b".secret.local"):
                self.assertIn(key, result.stderr)

    def test_test_lab(self):
        from fireemu_runner.manifest import Unserved, _event_trigger
        with self.assertRaises(Unserved) as failure:
            _event_trigger({"eventType": "google.firebase.testlab.testMatrix.v1.completed"})
        self.assertEqual((failure.exception.trigger_type, failure.exception.scope), ("testLab", "notPlanned"))


@unittest.skipUnless(AUTH_EVENTS, "requires the Functions SDK")
class BodyReads(unittest.TestCase):
    def test_nested_flask(self):
        import flask
        import time
        from firebase_functions import https_fn
        from fireemu_runner.manifest import build_manifest
        from fireemu_runner.serve import RunnerRouter
        from werkzeug.test import EnvironBuilder, run_wsgi_app

        app = flask.Flask(__name__)
        seen = []

        def read(req):
            if not seen and req.mimetype == "application/json":
                self.assertEqual(req.get_json(), {"x": 1})
            if not seen and req.mimetype == "application/x-www-form-urlencoded":
                self.assertEqual(req.form["x"], "y")
                return b"x=y"
            return req.get_data()

        @https_fn.on_request()
        def echo(req):
            if reader in ("inner", "both"):
                with app.request_context(req.environ):
                    seen.append(read(flask.request))
            if reader in ("outer", "both"):
                seen.append(read(req))
            self.assertIs(req.environ["wsgi.input_terminated"], True)
            self.assertEqual(req.environ["wsgi.input"].read(1), b"")
            return https_fn.Response("ok")

        functions = {"echo": echo}
        router = RunnerRouter(functions, build_manifest(functions), "demo", "secret")
        bodies = [("text/plain", b"hello"), ("application/json", b'{"x":1}'),
                  ("application/x-www-form-urlencoded", b"x=y")]
        bodies.extend(("application/octet-stream", bytes(size)) for size in (0, 1, 2, 8191, 8192, 8193, 65537))
        for reader in ("outer", "inner", "both"):
            for kind, data in bodies:
                for chunked in (False, True):
                    with self.subTest(reader=reader, kind=kind, chunked=chunked, size=len(data)):
                        seen.clear()
                        env = EnvironBuilder(path="/demo/us-central1/echo", method="POST", content_type=kind,
                                             headers={"x-fireemu-runner-secret": "secret"}).get_environ()
                        raw = io.BytesIO(data if chunked else data + b"NEXT")
                        env["wsgi.input"] = raw
                        env["CONTENT_LENGTH"] = str(len(data))
                        if chunked:
                            env.update(HTTP_TRANSFER_ENCODING="chunked")
                            env["wsgi.input_terminated"] = True
                            del env["CONTENT_LENGTH"]
                        start = time.monotonic()
                        result, status, _ = run_wsgi_app(router, env, buffered=True)
                        self.assertLess(time.monotonic() - start, 1)
                        self.assertEqual(status, "200 OK")
                        self.assertEqual(b"".join(result), b"ok")
                        self.assertEqual(seen, [data, b""] if reader == "both" else [data])
                        self.assertEqual(raw.tell(), len(data))


class Ignored(unittest.TestCase):
    """`functions.ignore` as firebase-tools' `createIgnoreMatcher` reads it: minimatch 3 with `matchBase` and `dot`."""

    def check(self, pattern, matching, others):
        for path in matching:
            self.assertTrue(reload.ignored(path, [pattern], "/src/fn"), f"{pattern} should cover {path}")
        for path in others:
            self.assertFalse(reload.ignored(path, [pattern], "/src/fn"), f"{pattern} should not cover {path}")

    def test_a_pattern_without_a_slash_names_the_last_segment(self):
        self.check("build", ["build", "a/build"], ["build.py", "build/a.py", "rebuild"])
        self.check("*.log", ["x.log", "a/b/x.log", ".log"], ["x.log.py", "log"])
        self.check("firebase-debug.*.log", ["firebase-debug.1.log"], ["firebase-debug.log"])
        self.check("?.py", ["a.py", "d/b.py"], ["ab.py"])

    def test_a_pattern_with_a_slash_is_anchored(self):
        self.check("deployment/*", ["deployment/a", "deployment/.env"], ["deployment", "x/deployment/a", "deployment/a/b"])
        self.check("a/*/c", ["a/b/c"], ["a/c", "a/b/b/c"])

    def test_globstars_cross_directories(self):
        self.check("**/dist/**", ["dist/a", "a/dist/b/c", "a/b/dist/.x"], ["dist", "a/dist", "distant/a"])
        self.check("deployment/**", ["deployment/a", "deployment/a/b"], ["deployment", "x/deployment/a"])
        self.check("a/**/z", ["a/z", "a/b/z", "a/b/c/z"], ["a", "z", "a/zz"])
        self.check("**/node", ["node", "a/node"], ["a/node/b"])

    def test_braces_and_classes(self):
        self.check("{dist,out}/*.js", ["dist/a.js", "out/b.js"], ["src/a.js", "dist/a/b.js"])
        self.check("v{1..3}", ["v1", "a/v3"], ["v4", "v"])
        self.check("[ab].py", ["a.py", "b.py"], ["c.py"])
        self.check("[!ab].py", ["c.py"], ["a.py"])

    def test_negation_covers_everything_else(self):
        self.check("!*.py", ["a.js", "dir"], ["a.py", "dir/a.py"])

    def test_an_absolute_pattern_names_the_path_on_disk(self):
        self.check("/src/fn/out/**", ["out/a"], ["other/a"])

    def test_comments_blank_entries_and_no_patterns(self):
        self.check("#build", [], ["#build", "build"])
        self.check("", [], ["a", "a/b"])
        self.assertFalse(reload.ignored("a", []))
        self.assertTrue(reload.ignored("a/x.pyc", ["b", "a/*.pyc"]))

    def test_a_capture_changes_only_with_covered_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.py").write_text("one")
            for name in ("deployment", "pkg/dist"):
                (root / name).mkdir(parents=True)
            patterns = ["deployment/*", "**/dist/**"]
            before = reload.capture(root, patterns=patterns)[0]
            (root / "deployment" / "out.json").write_text("x")
            (root / "pkg" / "dist" / "bundle.py").write_text("x")
            self.assertEqual(reload.capture(root, patterns=patterns)[0], before)
            (root / "pkg" / "helper.py").write_text("x")
            self.assertNotEqual(reload.capture(root, patterns=patterns)[0], before)

    def test_an_unusable_pattern_covers_nothing_and_is_reported_once(self):
        # A reversed range is no regular expression, and an unclosed class is a literal bracket.
        for pattern in ("[z-a]", "![z-a]", "a/[z-a]/*", "@([z-a]|b)"):
            reload._compile_glob.cache_clear()
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.check(pattern, [], ["a", "z", "b", "a/b", "main.py"])
            self.assertEqual(stderr.getvalue().count("\n"), 1, stderr.getvalue())
            self.assertIn(repr(pattern), stderr.getvalue())
        self.check("[]", ["[]"], ["a", "main.py"])
        self.check("[ab", ["[ab"], ["a", "b"])
        # The usable patterns beside it still count.
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(reload.ignored("x.log", ["[z-a]", "*.log"], "/src/fn"))

    def test_brace_expansion_is_bounded(self):
        self.check("v{1..256}", ["v1", "v256"], ["v257"])
        self.check("v{256..1}", ["v1", "v256"], ["v0"])
        self.check("{a,b}" * 8, ["abababab"], ["ababababa"])
        for pattern in ("v{1..257}", "v{257..1}", "!v{1..257}", "{1..999999}{1..999999}{1..999999}", "{a,b}" * 9,
                        "{a,b}" * 4000, "{" + ",".join("x" * 257) + "}", "{{1..200},{1..200}}", "{" * 5000 + "}" * 5000):
            reload._compile_glob.cache_clear()
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.check(pattern, [], ["v1", "11", "x", "ababababa", "main.py"])
            self.assertIn("is not a usable pattern", stderr.getvalue())
            self.assertLess(len(stderr.getvalue()), 512)

    def test_a_wide_range_is_refused_before_it_is_written_out(self):
        reload._compile_glob.cache_clear()
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(reload.ignored("v1", ["v{-999999..999999}"], "/src/fn"))
        self.assertLess(tracemalloc.get_traced_memory()[1], 1 << 20)


class Snapshots(unittest.TestCase):
    def test_reject_conflicting_regional_workers_before_launch(self):
        first = dict(name="echo", region="us-central1", secrets=["WEST"], entryPoint="echo", signature="http")
        for field, value in (("secrets", ["EAST"]), ("secrets", None), ("entryPoint", "other"), ("signature", "event")):
            second = dict(first, region="us-east1")
            if value is None:
                del second[field]
            else:
                second[field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "echo"):
                next(iter(reload._worker_specs([first, second])))

    def test_one_worker_per_name(self):
        first = {"name": "echo", "region": "us"}
        other = {"name": "work"}
        plan = [first, other, dict(first, region="asia"), other]
        self.assertEqual(list(reload._worker_specs(plan)), [first, other])

    """A snapshot of the source lies in another directory, and the patterns still name the source."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.source = Path(directory.name).resolve() / "fn"
        (self.source / "out").mkdir(parents=True)
        (self.source / "venv").mkdir()
        (self.source / "main.py").write_text("one")
        (self.source / "out" / "a.txt").write_text("x")
        self.snapshot = self.source.parent / "snapshot"
        # Every one of these reads differently against the snapshot's own path.
        self.rooted = [f"{self.source}/out/**", "**/fn/out/**", "!**/fn/main.py", f"{self.source}/main.py"]

    def test_discovery_skips_dependency_frames(self):
        for folder in ("venv", ".venv", "lib/site-packages", "lib/dist-packages"):
            with self.subTest(folder=folder):
                dependency = compile("raise ValueError('bad')", str(self.source / folder / "dep.py"), "exec")
                try:
                    exec(compile("exec(dependency)", str(self.source / "main.py"), "exec"), {"dependency": dependency})
                except ValueError as error:
                    self.assertEqual(diagnostics.discovery_failure(error, self.source), "main.py:1: ValueError: bad")
                else:
                    self.fail("dependency did not raise")

    def test_discovery_reports_the_innermost_user_frame(self):
        path = self.source / "out" / "handlers.py"
        try:
            exec(compile("def load():\n    raise ImportError('missing package')\nload()", str(path), "exec"), {})
        except ImportError as error:
            self.assertEqual(diagnostics.discovery_failure(error, self.source),
                             "out/handlers.py:2: load: ImportError: missing package")
        else:
            self.fail("fixture did not fail discovery")

    def test_hidden_environment_is_linked_and_not_hashed(self):
        hidden = self.source / ".venv"
        (hidden / "bin").mkdir(parents=True)
        (hidden / "bin/python").touch()
        self.snapshot.mkdir()
        stamp = reload.capture(self.source, self.snapshot)[0]
        self.assertTrue((self.snapshot / ".venv").is_symlink())
        self.assertEqual((self.snapshot / ".venv").resolve(), hidden)
        (hidden / "dependency.py").touch()
        self.assertEqual(reload.capture(self.source)[0], stamp)

    def test_the_source_and_its_snapshot_have_one_stamp(self):
        self.snapshot.mkdir()
        reload.capture(self.source, self.snapshot)
        for patterns in [[], ["out/**"], *([pattern] for pattern in self.rooted)]:
            with self.subTest(patterns=patterns):
                expected = reload.capture(self.source, patterns=patterns)[0]
                self.assertEqual(reload.capture(self.snapshot, patterns=patterns, match_root=self.source)[0], expected)
        for pattern in self.rooted:
            self.assertNotEqual(reload.capture(self.snapshot, patterns=[pattern])[0],
                                reload.capture(self.source, patterns=[pattern])[0], pattern)

    def test_an_edit_reloads_under_rooted_patterns(self):
        """Run the supervisor with a worker that only says hello, and answer it as the daemon does."""
        script = self.source.parent / "runner.py"
        script.write_text(
            "import json, os, sys\n"
            f"sys.path.insert(0, {str(Path(reload.__file__).resolve().parents[1])!r})\n"
            "from fireemu_runner import framing, reload\n"
            "if 'FIREEMU_SNAPSHOT_SOURCE' not in os.environ:\n"
            "    sys.exit(reload.supervise(sys.argv[1:]))\n"
            "text = open(os.path.join(os.environ['FIREEMU_SNAPSHOT_SOURCE'], 'main.py')).read()\n"
            "framing.FrameWriter(sys.stdout.buffer).write({'type': 'hello', 'manifest': {'functions': []}, 'httpPort': None, 'text': text})\n"
            "sys.stdin.buffer.read()\n")
        environment = {key: value for key, value in os.environ.items() if not key.startswith("FIREEMU_")}
        process = subprocess.Popen([sys.executable, "-B", str(script), "--source", str(self.source)], env=environment,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        watchdog = threading.Timer(60, process.kill)
        watchdog.start()
        errors = []
        drain = threading.Thread(target=lambda: errors.append(process.stderr.read()))
        drain.start()
        try:
            writer = framing.FrameWriter(process.stdin)

            def expect(kind):
                payload = framing.read_payload(process.stdout)
                self.assertIsNotNone(payload, "the supervisor ended")
                message = json.loads(payload)
                self.assertEqual(message["type"], kind)
                return message

            def load(generation):
                expect("python:refresh")
                writer.write({"type": "python:environment", "ignore": [self.rooted[0], self.rooted[1], "[z-a]"],
                              "variables": {}, "secrets": {}})
                text = expect("hello")["text"]
                writer.write({"type": "python:accept", "generation": generation})
                self.assertTrue(expect("python:activated")["ok"])
                return text

            self.assertEqual(load(1), "one")
            (self.source / "out" / "a.txt").write_text("a covered edit")
            (self.source / "main.py").write_text("two")
            self.assertEqual(load(2), "two")
            writer.write({"type": "shutdown"})
            self.assertEqual(process.wait(timeout=30), 0)
        finally:
            watchdog.cancel()
            if process.poll() is None:
                process.kill()
                process.wait()
            drain.join()
            process.stdin.close()
            process.stdout.close()
            process.stderr.close()
        self.assertNotIn(b"changed during snapshot", errors[0])


@unittest.skipUnless("firebase_functions" in sys.modules, "requires firebase-functions")
class FirebaseAlerts(unittest.TestCase):
    EVENT = "google.firebase.firebasealerts.alerts.v1.published"
    APP = "1:123:ios:abc"

    def test_sdk_alerts_register_on_the_google_channel(self):
        from firebase_functions import alerts_fn
        from firebase_functions.alerts import app_distribution_fn, billing_fn, crashlytics_fn, performance_fn
        from fireemu_runner.manifest import build_manifest

        cases = [
            (crashlytics_fn.on_new_fatal_issue_published, "crashlytics.newFatalIssue", self.APP),
            (app_distribution_fn.on_new_tester_ios_device_published, "appDistribution.newTesterIosDevice", self.APP),
            (performance_fn.on_threshold_alert_published, "performance.threshold", None),
            (billing_fn.on_plan_update_published, "billing.planUpdate", None),
        ]
        for decorator, alert_type, app_id in cases:
            with self.subTest(alert_type=alert_type):
                filters = {"alerttype": alert_type}
                kwargs = {}
                if app_id is not None:
                    filters["appid"] = app_id
                    kwargs["app_id"] = app_id
                specific = decorator(**kwargs)(lambda event: None)
                generic = alerts_fn.on_alert_published(alert_type=options.AlertType(alert_type), retry=True, **kwargs)(lambda event: None)
                manifest = json.loads(json.dumps(build_manifest({"specific": specific, "generic": generic})))
                self.assertEqual(manifest["ignored"], [])
                self.assertEqual([spec["name"] for spec in manifest["functions"]], ["specific", "generic"])
                for spec in manifest["functions"]:
                    self.assertEqual(spec["generation"], 2)
                    self.assertIs(spec["retry"], spec["name"] == "generic")
                    self.assertEqual(spec["trigger"], {
                        "type": "eventarc", "eventType": self.EVENT, "channel": "google", "filters": filters,
                    })

    def test_only_google_alerts_select_the_native_alert_filters(self):
        from fireemu_runner.manifest import Unserved, _event_trigger

        filters = {"alerttype": "custom.alert", "appid": "", "other": "value"}
        trigger = {"eventType": self.EVENT, "eventFilters": filters}
        self.assertEqual(_event_trigger(trigger)["filters"], {"alerttype": "custom.alert", "appid": ""})
        self.assertEqual(_event_trigger({**trigger, "channel": "google"})["filters"], {"alerttype": "custom.alert", "appid": ""})
        self.assertEqual(_event_trigger({**trigger, "channel": "custom"}), {
            "type": "eventarc", "eventType": self.EVENT, "channel": "custom", "filters": filters,
        })
        other = {**trigger, "eventType": self.EVENT + ".unknown"}
        self.assertEqual(_event_trigger({**other, "channel": "google"})["filters"], filters)
        with self.assertRaises(Unserved):
            _event_trigger(other)

    def test_explicit_google_alerts_validate_filters_without_losing_http_siblings(self):
        from firebase_functions import eventarc_fn, https_fn
        from fireemu_runner.manifest import build_manifest

        http = https_fn.on_request()(lambda request: "ok")
        limits = {"alerttype": "é" * 64, "appid": "界" * 85}
        for filters, invalid_field in [
            (limits, None),
            ({"alerttype": "custom.alert"}, None),
            ({"appid": self.APP}, "alerttype"),
            ({**limits, "alerttype": limits["alerttype"] + "a"}, "alerttype"),
            ({**limits, "alerttype": "a\x00b"}, "alerttype"),
            ({**limits, "appid": limits["appid"] + "b"}, "appid"),
            ({**limits, "appid": "a\x00b"}, "appid"),
        ]:
            with self.subTest(filters=filters):
                alert = eventarc_fn.on_custom_event_published(event_type=self.EVENT, channel="google", filters=filters)(lambda event: None)
                manifest = build_manifest({"alert": alert, "http": http})
                triggers = {spec["name"]: spec["trigger"] for spec in manifest["functions"]}
                self.assertEqual(triggers.pop("http"), {"type": "http", "callable": False})
                if invalid_field is None:
                    self.assertEqual(manifest["ignored"], [])
                    self.assertEqual(triggers["alert"], {
                        "type": "eventarc", "eventType": self.EVENT, "channel": "google", "filters": filters,
                    })
                else:
                    self.assertEqual(triggers, {})
                    (ignored,) = manifest["ignored"]
                    self.assertEqual(ignored["name"], "alert")
                    self.assertEqual(ignored["triggerType"], "eventarc")
                    self.assertIn("eventFilters." + invalid_field, ignored["reason"])

    def test_invalid_alert_filters_do_not_reach_native_registration(self):
        from fireemu_runner.manifest import Unserved, _event_trigger

        for filters, field in [({}, "alerttype"), ({"alerttype": 1}, "alerttype"),
                               ({"alerttype": "billing.planUpdate", "appid": False}, "appid")]:
            with self.subTest(filters=filters):
                with self.assertRaises(Unserved) as failure:
                    _event_trigger({"eventType": self.EVENT, "eventFilters": filters})
                self.assertEqual(failure.exception.trigger_type, "eventarc")
                self.assertIn("eventFilters." + field, failure.exception.reason)

    def test_alert_filters_accept_the_native_byte_limits(self):
        from fireemu_runner.manifest import _event_trigger

        for alert_type, app_id in [("a" * 128, "b" * 255), ("é" * 64, "界" * 85)]:
            with self.subTest(alert_type=alert_type):
                filters = {"alerttype": alert_type, "appid": app_id}
                trigger = _event_trigger({"eventType": self.EVENT, "eventFilters": filters})
                self.assertEqual(trigger["filters"], filters)

    def test_invalid_alert_strings_are_ignored_without_losing_http_siblings(self):
        from firebase_functions import alerts_fn, https_fn
        from fireemu_runner.manifest import build_manifest

        http = https_fn.on_request()(lambda request: "ok")
        for field, value in [
            ("alerttype", "a" * 129),
            ("alerttype", "é" * 64 + "a"),
            ("alerttype", "a\x00b"),
            ("appid", "b" * 256),
            ("appid", "界" * 85 + "b"),
            ("appid", "a\x00b"),
            ("appid", "\ud800"),
        ]:
            with self.subTest(field=field, value=value):
                alert_type = value if field == "alerttype" else "custom.alert"
                app_id = value if field == "appid" else self.APP
                alert = alerts_fn.on_alert_published(alert_type=alert_type, app_id=app_id)(lambda event: None)
                manifest = build_manifest({"alert": alert, "http": http})
                self.assertEqual([spec["name"] for spec in manifest["functions"]], ["http"])
                self.assertEqual(manifest["functions"][0]["trigger"], {"type": "http", "callable": False})
                (ignored,) = manifest["ignored"]
                self.assertEqual(ignored["name"], "alert")
                self.assertEqual(ignored["triggerType"], "eventarc")
                self.assertEqual(ignored["scope"], "unsupported")
                self.assertIn("eventFilters." + field, ignored["reason"])

    def test_eventarc_delivers_alert_attributes_and_typed_payload_to_crashlytics(self):
        from firebase_functions.alerts import crashlytics_fn
        from fireemu_runner.dispatch import _deliver

        seen = []
        handler = crashlytics_fn.on_new_fatal_issue_published()(seen.append)
        event = {
            "specversion": "1.0", "id": "ui-alert", "type": self.EVENT,
            "source": "//firebasealerts.googleapis.com/projects/demo-proj", "alerttype": "crashlytics.newFatalIssue",
            "data": {"createTime": "2026-01-02T03:04:05Z", "payload": {
                "issue": {"id": "issue-1", "title": "Crash", "subtitle": "main", "appVersion": "1.2.3"},
            }},
        }
        _deliver("eventarc", handler, event)
        _deliver("eventarc", handler, {**event, "appid": self.APP})
        self.assertEqual([alert.app_id for alert in seen], [None, self.APP])
        for alert in seen:
            self.assertEqual(alert.alert_type, "crashlytics.newFatalIssue")
            self.assertEqual(alert.data.payload.issue.id, "issue-1")


@unittest.skipUnless(AUTH_EVENTS, "needs firebase-functions 0.7.0")
class AuthEvents(unittest.TestCase):
    CREATED = "google.firebase.auth.user.v2.created"
    DELETED = "google.firebase.auth.user.v2.deleted"

    def trigger(self, function):
        from fireemu_runner import manifest

        # The endpoint as the SDK declares it, which is what the runner reads.
        event_trigger = function.__firebase_endpoint__.eventTrigger
        return manifest._event_trigger(event_trigger)

    def deliver(self, function, event):
        from fireemu_runner import dispatch

        dispatch._deliver("auth", function, event)

    def event(self, kind, user, **attributes):
        return {
            "specversion": "1.0", "id": "e1", "type": f"google.firebase.auth.user.v2.{kind}",
            "source": "//identitytoolkit.googleapis.com/projects/demo-proj", "subject": "users/u1",
            "time": "2026-01-02T03:04:05.678Z", "datacontenttype": "application/json",
            "data": {"oldValue" if kind == "deleted" else "value": user}, **attributes,
        }

    USER = {
        "uid": "u1", "email": "a@example.com", "emailVerified": True, "disabled": False, "customClaims": {"role": "x"},
        "metadata": {"createTime": "2026-01-02T03:04:05Z", "lastSignInTime": "2026-01-02T03:04:06Z"},
        "providerData": [{"uid": "a@example.com", "providerId": "password", "email": "a@example.com"}],
    }

    def test_the_manifest_keeps_a_tenant_filter(self):
        def handler(event):
            del event

        self.assertEqual(self.trigger(identity_fn.on_user_created()(handler)), {"type": "auth", "eventType": self.CREATED})
        self.assertEqual(self.trigger(identity_fn.on_user_deleted(tenant_id="acme-1")(handler)),
                         {"type": "auth", "eventType": self.DELETED, "tenantId": "acme-1"})
        self.assertEqual(self.trigger(identity_fn.on_user_created(tenant_id=options.IS_NOT_TENANT)(handler)),
                         {"type": "auth", "eventType": self.CREATED})

    def test_the_handler_gets_the_user(self):
        seen = []
        self.deliver(identity_fn.on_user_created()(seen.append), self.event("created", self.USER))
        self.deliver(identity_fn.on_user_deleted()(seen.append), self.event("deleted", self.USER, tenantid="acme-1"))
        self.assertEqual([event.type for event in seen], [self.CREATED, self.DELETED])
        self.assertEqual([event.tenant_id for event in seen], [None, "acme-1"])
        for event in seen:
            self.assertEqual((event.data.uid, event.data.email, event.subject), ("u1", "a@example.com", "users/u1"))
            self.assertEqual(event.data.provider_data[0].uid, "a@example.com")
            self.assertEqual(event.data.metadata.creation_time.isoformat(), "2026-01-02T03:04:05+00:00")
            self.assertEqual(event.data.custom_claims, {"role": "x"})

    def test_the_sdk_skips_tenant_users_for_is_not_tenant(self):
        seen = []
        function = identity_fn.on_user_created(tenant_id=options.IS_NOT_TENANT)(seen.append)
        self.deliver(function, self.event("created", self.USER, tenantid="acme-1"))
        self.assertEqual(seen, [])
        self.deliver(function, self.event("created", self.USER))
        self.assertEqual(len(seen), 1)


@unittest.skipUnless("firebase_functions" in sys.modules, "requires firebase-functions")
class RegionalDelivery(unittest.TestCase):
    def test_http_regions(self):
        from firebase_functions import https_fn
        from fireemu_runner.manifest import build_manifest
        from fireemu_runner.serve import RunnerRouter
        from werkzeug.test import Client

        @https_fn.on_request(region=["us-central1", "asia-northeast1"])
        def echo(req):
            self.assertFalse([key for key in req.environ if key.startswith("HTTP_X_FIREEMU_")])
            return https_fn.Response(json.dumps([req.script_root, req.path, req.environ["RAW_URI"], req.environ["REQUEST_URI"]]))

        functions = {"echo": echo}
        client = Client(RunnerRouter(functions, build_manifest(functions), "demo", "secret"))
        headers = {"x-fireemu-runner-secret": "secret", "X-Fireemu-Credential-Verified": "1",
                   "X-Fireemu-AppCheck-Verified": "1", "X-Fireemu-Invocation-Id": "request"}
        with client.get("/demo/us-central1/echo/a%20b?q=%2F", headers=headers) as response:
            self.assertEqual(response.get_json(force=True), ["", "/a b", "/a%20b?q=%2F", "/a%20b?q=%2F"])
        for region, status in [("us-central1", 200), ("asia-northeast1", 200), ("unknown", 404)]:
            response = client.get(f"/demo/{region}/echo", headers={"x-fireemu-runner-secret": "secret"})
            self.assertEqual(response.status_code, status)
            response.close()

    def test_task_headers(self):
        import base64
        from itertools import product
        from fireemu_runner.dispatch import _deliver_task

        for strict, retry, oidc in product((False, True), repeat=3):
            seen = {}
            def handler(request):
                seen.update(request.headers)
                return "ok"

            schedule = "1970-01-01T00:00:01.123456789Z"
            event = {"id": "id", "body": "e30=", "scheduleTime": schedule,
                     "headers": {"User-Agent": "custom", "X-Google-Test": "custom", "Authorization": "custom",
                                 "Host": "bad.example", "X-CloudTasks-TaskName": "custom"}}
            if oidc:
                event["oidc"] = {"serviceAccountEmail": "worker@example.com", "audience": "local"}
            message = {"event": event, "taskStrict": strict, "attempt": 1 + retry, "taskEpochSeconds": 123}
            if retry:
                message.update(taskPreviousResponse=503, taskRetryReason="unavailable")
            self.assertEqual(_deliver_task(handler, message, {"name": "work"}), 200)
            headers = {key.lower(): value for key, value in seen.items()}
            self.assertNotEqual(headers["host"], "bad.example")
            self.assertEqual(headers["x-cloudtasks-taskname"], "id")
            self.assertEqual(headers["user-agent"], "Google-Cloud-Tasks" if strict else "custom")
            self.assertEqual(headers["x-cloudtasks-tasketa"], "1.123456" if strict else schedule)
            self.assertEqual(headers.get("x-google-test"), None if strict else "custom")
            self.assertEqual(headers.get("x-cloudtasks-taskretryreason"), "unavailable" if strict and retry else None)
            if strict and oidc:
                header, payload, signature = headers["authorization"].split(".")
                self.assertEqual((header, signature), ("Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0", ""))
                self.assertEqual(json.loads(base64.urlsafe_b64decode(payload + "==")), {
                    "aud": "local", "email": "worker@example.com", "email_verified": True,
                    "iat": 123, "exp": 3723, "iss": "https://accounts.google.com", "sub": "03169121373824157188"})
            else:
                self.assertEqual(headers["authorization"], "custom")

    def test_sparse_task_headers(self):
        from fireemu_runner.dispatch import _deliver_task

        event = {"id": "id", "body": "e30=", "scheduleTime": "1969-12-31T23:59:59.500Z",
                 "oidc": {"serviceAccountEmail": "worker@example.com", "audience": "local"}}
        for extra, reason in [({"attempt": 2}, ""), ({"taskPreviousResponse": 503}, ""), ({"taskRetryReason": "busy"}, "busy")]:
            def handler(request):
                self.assertEqual(request.headers["X-CloudTasks-TaskRetryReason"], reason)
                self.assertEqual(request.headers["X-CloudTasks-TaskETA"], "-0.500000")
                self.assertTrue(request.headers["Authorization"].startswith("Bearer "))
                return "ok"

            _deliver_task(handler, {"event": event, "taskStrict": True, **extra}, {"name": "work"})

    def test_task_timeout(self):
        from fireemu_runner import dispatch

        spec = {"name": "work", "entryPoint": "work", "trigger": {"type": "tasks"}}
        worker = dispatch.Dispatcher({"work": lambda: None}, {"functions": [spec]}, None, fixed_identity=True)
        with patch.object(dispatch, "_deliver_task", return_value=200):
            metadata = {}
            self.assertIsNone(worker._deliver_held({"trigger": "tasks", "function": "work"}, metadata))
            self.assertEqual(metadata, {"taskStatus": 200})
        for limited, reason in [(True, "task function execution timed out"), (False, "task dispatch deadline exceeded")]:
            for elapsed in (999_999_999, 1_000_000_000, 1_000_000_001):
                message = {"trigger": "tasks", "function": "work", "taskStrict": True,
                           "taskTimeoutMs": 1000, "taskFunctionLimited": limited}
                metadata = {}
                with patch.object(dispatch, "_deliver_task", return_value=200), patch.object(dispatch, "time") as clock:
                    clock.monotonic_ns.side_effect = [100, 100, 100 + elapsed]
                    result = worker._deliver_held(message, metadata)
                if elapsed < 1_000_000_000:
                    self.assertIsNone(result)
                    self.assertEqual(metadata, {"taskStatus": 200})
                else:
                    self.assertEqual(result, (reason, reason))
                    self.assertEqual(metadata, {"taskStatus": 504, "taskTimedOut": True})
        # If the budget expires while waiting at EnvironmentGate, do not invoke the user handler.
        message = {"trigger": "tasks", "function": "work", "taskStrict": True,
                   "taskTimeoutMs": 1000, "taskFunctionLimited": True}
        metadata = {}
        with patch.object(dispatch, "_deliver_task", return_value=200) as deliver_mock, patch.object(dispatch, "time") as clock:
            clock.monotonic_ns.side_effect = [100, 100 + 1_000_000_000]
            result = worker._deliver_held(message, metadata)
        deliver_mock.assert_not_called()
        self.assertEqual(result, ("task function execution timed out", "task function execution timed out"))
        self.assertEqual(metadata, {"taskStatus": 504, "taskTimedOut": True})
        # If the budget expires between Dispatcher.start() and worker execution, do not invoke user code.
        frames = []
        writer = type("W", (), {"write": lambda self, frame: frames.append(frame)})()
        start_worker = dispatch.Dispatcher({"work": lambda: None}, {"functions": [spec]}, writer, fixed_identity=True)
        start_msg = {"invocationId": "inv-1", "trigger": "tasks", "function": "work", "taskStrict": True,
                     "taskTimeoutMs": 1000, "taskFunctionLimited": True}
        launched = []
        class _FakeThread:
            def __init__(self, target, args, daemon, name):
                launched.append((target, args))
            def start(self):
                pass
        self.assertTrue(start_worker.reserve())
        with patch.object(dispatch.threading, "Thread", _FakeThread), \
             patch.object(dispatch, "_deliver_task", return_value=200) as deliver_mock, \
             patch.object(dispatch, "time") as clock:
            clock.monotonic_ns.side_effect = [100, 100 + 1_000_000_000]
            start_worker.start(start_msg)
            self.assertEqual(len(launched), 1)
            target, args = launched[0]
            target(*args)
        deliver_mock.assert_not_called()
        result_frames = [f for f in frames if f.get("type") == "result"]
        self.assertEqual(len(result_frames), 1)
        self.assertFalse(result_frames[0]["ok"])
        self.assertTrue(result_frames[0]["taskTimedOut"])
        self.assertEqual(result_frames[0]["taskStatus"], 504)
        # If _deliver_task raises after the budget expires, report timeout rather than generic failure.
        metadata = {}
        with patch.object(dispatch, "_deliver_task", side_effect=RuntimeError("boom")), patch.object(dispatch, "time") as clock:
            clock.monotonic_ns.side_effect = [100, 100 + 1_000_000_000]
            result = worker._deliver_held(message, metadata, received_ns=100)
        self.assertEqual(result, ("task function execution timed out", "task function execution timed out"))
        self.assertEqual(metadata, {"taskStatus": 504, "taskTimedOut": True})

    def test_task_delivery(self):
        import base64
        from firebase_functions import tasks_fn
        from fireemu_runner.dispatch import Dispatcher
        from fireemu_runner.manifest import build_manifest

        seen = []

        @tasks_fn.on_task_dispatched()
        def work(req):
            if req.data == "fail":
                raise RuntimeError("task rejected")
            seen.append((req.data, req.raw_request.headers["X-CloudTasks-TaskName"]))

        functions = {"work": work}
        worker = Dispatcher(functions, build_manifest(functions), None)
        event = {"body": base64.b64encode(b'{"data":42}').decode(), "id": "job"}
        message = {"trigger": "tasks", "function": "work", "event": event}
        metadata = {}
        self.assertIsNone(worker._deliver_held(message, metadata))
        self.assertEqual(metadata["taskStatus"], 200)
        self.assertEqual(seen, [(42, "job")])
        event["body"] = base64.b64encode(b'{"data":"fail"}').decode()
        with self.assertLogs(level="WARNING"):
            self.assertIsNotNone(worker._deliver_held(message, metadata))
        self.assertEqual(metadata["taskStatus"], 500)
        self.assertEqual(len(seen), 1)


if __name__ == "__main__":
    unittest.main()
