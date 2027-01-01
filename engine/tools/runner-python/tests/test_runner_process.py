"""The real runner as a process: hello, invoke dispatch, output hygiene, shutdown and failures."""

import json
import subprocess
import sys

import pytest

from conftest import FIXTURE
from harness import SCRIPT, SECRET, Runner

FS = "google.cloud.firestore.document.v1."


@pytest.fixture(scope="module")
def runner():
    process = Runner()
    process.hello()
    yield process
    process.kill()


def test_hello_announces_the_python_runner_its_http_port_and_the_manifest(runner):
    hello = runner.hello()
    assert hello["runner"] == "python"
    assert hello["codebase"] == "default"
    assert isinstance(hello["httpPort"], int) and hello["httpPort"] > 0
    assert hello["version"].startswith("3.")
    assert hello["clock"] == {"version": 1, "date": True, "timers": False}
    for key in ("appCheck", "adminAppCheck", "inspectorPort"):
        assert key not in hello
    manifest = hello["manifest"]
    served = {entry["name"] for entry in manifest["functions"]}
    assert {"hello", "add", "fs_created", "fs_literal", "fs_options"} <= served
    assert manifest["ignored"] == []


@pytest.mark.parametrize(
    "overrides, fragment",
    [
        ({"function": "nope"}, "unknown function"),
        ({"function": "fs_created", "entry_point": "other"}, "entry point does not match"),
        ({"function": "fs_created", "trigger": "pubsub"}, "trigger does not match"),
        # An HTTP function is never invoked by a frame.
        ({"function": "hello", "trigger": "firestore"}, "trigger does not match"),
        ({"function": "hello", "trigger": "http"}, "trigger does not match"),
    ],
)
def test_an_invoke_that_does_not_match_the_manifest_is_refused_and_nothing_runs(runner, overrides, fragment):
    before = runner.seen()
    arguments = {"function": "fs_created", "trigger": "firestore", "entry_point": None, **overrides}
    result = runner.invoke(f"refused-{fragment[:6]}-{overrides['function']}", arguments["function"], arguments["trigger"], {"type": FS + "created"}, entry_point=arguments["entry_point"])
    assert result["ok"] is False
    assert fragment in result["error"]
    assert runner.seen() == before


def test_user_output_in_every_form_never_reaches_the_protocol_channel(runner):
    status, _, body = runner.request("/demo-proj/us-central1/noisy")
    assert (status, body) == (200, b"ok")
    # Collecting every frame shows the channel is clean: a stray byte becomes a "corrupt" frame.
    assert [frame for frame in runner.frames if frame["type"] == "corrupt"] == []
    for text in ("python print", "raw fd write", "child process", "sys.stdout write", "sdk logger line"):
        assert text in runner.stderr


def test_the_http_server_logs_no_request_lines_on_stderr(runner):
    # Werkzeug's own request log would otherwise land on the runner's stderr, which is for user output.
    runner.request("/demo-proj/us-central1/hello")
    assert "GET /" not in runner.stderr and "HTTP/1" not in runner.stderr


def test_a_shutdown_frame_ends_the_runner_cleanly():
    process = Runner()
    process.hello()
    process.send({"type": "shutdown"})
    assert process.process.wait(10) == 0
    process.close()


def test_the_end_of_stdin_ends_the_runner_cleanly():
    process = Runner()
    process.hello()
    assert process.close() == 0


@pytest.mark.parametrize("garbage", [b"x\n", b"05\n{}", b"3\n[1]", b"9\nshort"])
def test_a_corrupt_frame_stops_the_runner_with_status_2_and_a_fixed_reason(garbage):
    process = Runner()
    process.hello()
    process.send_raw(garbage)
    assert process.close() == 2
    assert "invalid runner frame" in process.stderr


def test_user_code_that_fails_to_load_exits_before_any_hello(tmp_path):
    (tmp_path / "main.py").write_text("raise RuntimeError('does not load')\n")
    process = Runner(source=tmp_path)
    assert process.close() == 1
    assert [frame for frame in process.frames if frame["type"] == "hello"] == []
    assert "RuntimeError: does not load" in process.stderr


def test_a_missing_main_py_says_so(tmp_path):
    process = Runner(source=tmp_path)
    assert process.close() == 1
    assert "main.py" in process.stderr


def test_remote_config_trigger_is_served_and_invoked_end_to_end(tmp_path):
    (tmp_path / "main.py").write_text(
        "from firebase_admin import initialize_app\n"
        "from firebase_functions import remote_config_fn, firestore_fn\n"
        "initialize_app()\n"
        "@remote_config_fn.on_config_updated()\n"
        "def on_rc_update(event):\n"
        "    print(f'rc-version:{event.data.version_number}')\n"
        "@firestore_fn.on_document_created(document='a/{id}')\n"
        "def served(event):\n    pass\n"
    )
    process = Runner(source=tmp_path)
    manifest = process.hello()["manifest"]
    names = {entry["name"]: entry["trigger"] for entry in manifest["functions"]}
    assert names["on_rc_update"] == {"type": "remoteConfig"}
    assert "served" in names
    assert manifest.get("ignored", []) == []
    result = process.invoke(
        "inv-rc-1",
        "on_rc_update",
        "remoteConfig",
        {
            "specversion": "1.0",
            "id": "rc-1",
            "source": "//firebaseremoteconfig.googleapis.com/projects/demo-app",
            "type": "google.firebase.remoteconfig.remoteConfig.v1.updated",
            "time": "2026-01-01T00:00:01Z",
            "data": {
                "versionNumber": 7,
                "updateTime": "2026-01-01T00:00:01Z",
                "updateUser": {"email": "dev@example.test"},
                "updateOrigin": "CONSOLE",
                "updateType": "INCREMENTAL_UPDATE",
            },
        },
    )
    assert result["ok"] is True, result
    # Nanosecond RFC 3339 timestamps (9 fractional digits) must also succeed with the real SDK.
    for idx, (ev_time, upd_time) in enumerate(
        (
            ("2026-01-01T00:00:02.123456789Z", "2026-01-01T00:00:02Z"),
            ("2026-01-01T00:00:03Z", "2026-01-01T00:00:03.987654321Z"),
            ("2026-01-01T00:00:04.111222333Z", "2026-01-01T00:00:04.444555666Z"),
            ("2026-01-01t00:00:05.123456789z", "2026-01-01t00:00:05z"),
        ),
        start=2,
    ):
        nano = process.invoke(
            f"inv-rc-{idx}",
            "on_rc_update",
            "remoteConfig",
            {
                "specversion": "1.0",
                "id": f"rc-{idx}",
                "source": "//firebaseremoteconfig.googleapis.com/projects/demo-app",
                "type": "google.firebase.remoteconfig.remoteConfig.v1.updated",
                "time": ev_time,
                "data": {
                    "versionNumber": 7 + idx,
                    "updateTime": upd_time,
                    "updateUser": {"email": "dev@example.test"},
                    "updateOrigin": "CONSOLE",
                    "updateType": "INCREMENTAL_UPDATE",
                },
            },
        )
        assert nano["ok"] is True, nano
    assert process.close() == 0


def test_a_codebase_without_http_functions_announces_no_port(tmp_path):
    (tmp_path / "main.py").write_text(
        "from firebase_admin import initialize_app\n"
        "from firebase_functions import firestore_fn\n"
        "initialize_app()\n"
        "@firestore_fn.on_document_created(document='a/{id}')\n"
        "def only(event):\n    pass\n"
    )
    process = Runner(source=tmp_path)
    hello = process.hello()
    assert hello["httpPort"] is None
    assert [entry["name"] for entry in hello["manifest"]["functions"]] == ["only"]
    assert process.close() == 0


def test_the_secret_is_not_left_in_the_environment_user_code_sees(tmp_path):
    (tmp_path / "main.py").write_text(
        "import os\n"
        "from firebase_functions import https_fn\n"
        "@https_fn.on_request()\n"
        "def env(request):\n"
        "    return {'secret': os.environ.get('FIREEMU_RUNNER_SECRET'), 'local': os.environ.get('FIREEMU_LOCAL_SECRETS_JSON')}\n"
    )
    process = Runner(source=tmp_path, extra_env={"FIREEMU_LOCAL_SECRETS_JSON": "{\"A\":\"b\"}"})
    status, _, body = process.request("/demo-proj/us-central1/env")
    assert status == 200
    assert json.loads(body) == {"secret": None, "local": None}
    process.close()
