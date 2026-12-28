"""Lightweight Python Test World wrapper for fireemu.

Speaks the `fireemu up --ready-file ... --owner-stdin` readiness descriptor and Control REST API
using only the Python standard library.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

_BASELINE_SNAPSHOT = "__fireemu_baseline__"
DEFAULT_CLOCK_START = "2026-01-01T00:00:00Z"
_UNSET = object()


# How much longer than the requested wait an awaitIdle request may take: the daemon holds the
# answer for up to `timeoutSeconds` and then still has to build and send it.
AWAIT_IDLE_REQUEST_MARGIN_S = 5.0


# The `fireemu up` options that take a value (`parse_raw_options` in crates/fireemu/src/main.rs).
# Their value is never read as an option, so `--functions --no-config-discovery` names a
# directory and leaves discovery on. Options with an optional value take none that starts with
# `-`, so they need no entry.
_VALUE_OPTIONS = frozenset(
    {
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
)


def _config_options(extra_args: Sequence[str]) -> tuple[bool, bool]:
    """Reads `extra_args` as the daemon does and answers (a configuration file is named,
    discovery is off): `--config` names one, `--firebase-json` and `--no-config-discovery` turn
    the search for `fireemu.toml` / `fireemu.json` off."""
    named = off = False
    i = 0
    while i < len(extra_args):
        arg = extra_args[i]
        if arg in ("--config", "-c") or arg.startswith("--config="):
            named = True
        elif arg in ("--firebase-json", "--no-config-discovery"):
            off = True
        i += 2 if arg in _VALUE_OPTIONS else 1
    return named, off


def _await_idle_request_timeout(request_timeout_s: float, timeout_seconds: int) -> float:
    """The socket timeout of one awaitIdle request: long enough for the daemon's own wait."""
    return max(request_timeout_s, timeout_seconds + AWAIT_IDLE_REQUEST_MARGIN_S)


def _effective_uid() -> int:
    """`os.geteuid()`, replaceable in tests; only called on POSIX."""
    return os.geteuid()


def _trusts_owner(owner: int, *, euid: int, sudo_uid: str | None) -> bool:
    """`Trust::trusts` of crates/fireemu/src/config_discovery.rs: the effective user, root, and,
    when the effective user is root, the user `SUDO_UID` names (parsed as Rust parses a `u32`:
    ASCII digits with an optional leading plus sign)."""
    if owner == euid or owner == 0:
        return True
    if euid != 0 or sudo_uid is None or re.fullmatch(r"\+?[0-9]+", sudo_uid, re.ASCII) is None:
        return False
    # Leading zeros are allowed in any number; strip them so `int` never meets its digit limit.
    digits = sudo_uid.lstrip("+").lstrip("0") or "0"
    return len(digits) <= 10 and int(digits) == owner


def _open_regular_file(path: Path, contents: bytearray | None = None) -> os.stat_result | None:
    """`config_discovery::open`: the candidate's metadata read from a handle opened for reading
    (following a symbolic link, never blocking on a FIFO), or `None` when it cannot be opened or
    is not a regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        if contents is not None:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                contents.extend(stream.read())
    except OSError:
        return None
    finally:
        os.close(fd)
    return info


def _discovers_project_config(
    cwd: str | None,
    *,
    config_path: str | None,
    firebase_json: str | None,
    no_config_discovery: bool,
    extra_args: Sequence[str],
) -> bool:
    """Whether `fireemu up`, started in `cwd` with these options, loads a fireemu configuration
    file: one named with `--config`, or the `fireemu.toml` / `fireemu.json` the daemon discovers in
    its working directory. Mirrors `discover_project_config` (crates/fireemu/src/main.rs) and
    `config_discovery::discover`; a `firebase.json` cannot set the clock, so it is not looked for."""
    named, off = _config_options(extra_args)
    if config_path is not None or named:
        return True
    if firebase_json is not None or no_config_discovery or off:
        return False
    posix = os.name == "posix"
    try:
        # Without a working directory the daemon searches nothing (`NoWorkingDirectory`).
        directory = Path(cwd) if cwd is not None else Path.cwd()
        directory_stat = os.stat(directory)
    except (OSError, ValueError):
        return False
    if posix and directory_stat.st_mode & 0o002:
        return False  # a working directory any user can write is not searched
    toml = _open_regular_file(directory / "fireemu.toml")
    json_file = _open_regular_file(directory / "fireemu.json")
    if toml is not None and json_file is not None:
        return True  # both: the daemon refuses to start, so no default is worth adding
    found = toml if toml is not None else json_file
    if found is None:
        return False
    if not posix:
        return True
    if not _trusts_owner(found.st_uid, euid=_effective_uid(), sudo_uid=os.environ.get("SUDO_UID")):
        return False  # skipped by the daemon with a warning; its built-in defaults apply
    return not found.st_mode & 0o002


def _clock_start_args(
    *,
    clock_start: str | None,
    clock_start_explicit: bool,
    cwd: str | None,
    config_path: str | None,
    firebase_json: str | None,
    no_config_discovery: bool,
    extra_args: Sequence[str],
) -> list[str]:
    """The `--clock-start` arguments: an explicit `clock_start` always, the SDK default only when
    the daemon loads no configuration file, so a file's `daemon.clockStart` / `daemon.clock` wins."""
    if clock_start is None:
        return []
    if not clock_start_explicit and _discovers_project_config(
        cwd,
        config_path=config_path,
        firebase_json=firebase_json,
        no_config_discovery=no_config_discovery,
        extra_args=extra_args,
    ):
        return []
    return ["--clock-start", clock_start]

_ENDPOINT_ENV_MAP = {
    "firestore": "FIRESTORE_EMULATOR_HOST",
    "auth": "FIREBASE_AUTH_EMULATOR_HOST",
    "storage": "FIREBASE_STORAGE_EMULATOR_HOST",
    "functions": "FIREEMU_FUNCTIONS_HOST",
    "eventarc": "CLOUD_EVENTARC_EMULATOR_HOST",
    "tasks": "CLOUD_TASKS_EMULATOR_HOST",
    "pubsub": "PUBSUB_EMULATOR_HOST",
    "database": "FIREBASE_DATABASE_EMULATOR_HOST",
    "appcheck": "FIREEMU_APP_CHECK_EMULATOR_HOST",
    "hub": "FIREBASE_EMULATOR_HUB",
    "logging": "FIREBASE_LOGGING_EMULATOR_HOST",
}

_MANAGED_ENV_VARS = frozenset(
    {
        *_ENDPOINT_ENV_MAP.values(),
        "FIREEMU_HOSTING_HOST",
        "FIREBASE_CONFIG",
        "FIREBASE_FIRESTORE_EMULATOR_ADDRESS",
        "STORAGE_EMULATOR_HOST",
        "FIREEMU_CONTROL_TOKEN",
        "FIREEMU_CONTROL_URL",
        "FIREEMU_AUTH_JWKS_URL",
        "FIREEMU_APP_CHECK_JWKS_URL",
        "FIREEMU_APP_CHECK_DEBUG_TOKEN_URL",
    }
)


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    url: str


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects are refused for control requests", headers, fp)


_CONTROL_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _parse_endpoint(raw: str) -> Endpoint:
    target = raw if "://" in raw else f"http://{raw}"
    parsed = urllib.parse.urlparse(target)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return Endpoint(host=host, port=port, url=f"{parsed.scheme}://{parsed.netloc}")


class TestWorldClock:
    """Virtual clock controls for a running TestWorld."""

    def __init__(self, world: TestWorld) -> None:
        self._world = world

    def get(self) -> dict[str, Any]:
        return self._world.control("GET", "/v1/sessions/default")

    def freeze(self) -> dict[str, Any]:
        return self._world.control("POST", "/v1/sessions/default/clock:freeze", {})

    def resume(self) -> dict[str, Any]:
        return self._world.control("POST", "/v1/sessions/default/clock:resume", {})

    def set(self, instant: str, *, allow_backwards: bool = False) -> dict[str, Any]:
        return self._world.control(
            "POST",
            "/v1/sessions/default/clock:set",
            {"instant": instant, "allowBackwards": allow_backwards},
        )

    def advance(self, milliseconds: int) -> dict[str, Any]:
        return self._world.control(
            "POST",
            "/v1/sessions/default/clock:advance",
            {"millis": int(milliseconds)},
        )

    def advance_to(self, instant: str) -> dict[str, Any]:
        return self._world.control(
            "POST",
            "/v1/sessions/default/clock:advanceTo",
            {"instant": instant},
        )

    def run_due(self, budget: int = 1000) -> dict[str, Any]:
        if not isinstance(budget, int) or isinstance(budget, bool) or not (1 <= budget <= 10000):
            raise ValueError("budget must be an integer between 1 and 10000")
        return self._world.control(
            "POST",
            "/v1/sessions/default/clock:runDue",
            {"budget": budget},
        )

    def advance_and_settle(
        self,
        milliseconds: int,
        *,
        scope: str = "runnable",
        timeout_seconds: int = 20,
        run_timers: bool = False,
        timer_budget: int = 1000,
    ) -> dict[str, Any]:
        clock = self.advance(milliseconds)
        timers = self.run_due(timer_budget) if run_timers else None
        idle = self._world.await_idle(scope=scope, timeout_seconds=timeout_seconds)
        return {"clock": clock, "timers": timers, "idle": idle}


class _Diagnostics:
    def __init__(self, output: Any = None) -> None:
        self.output = output
        self.pending = bytearray()
        self.drop = False

    def write(self, data: bytes) -> None:
        for index, part in enumerate(data.split(b"\n")):
            if index:
                self.finish()
            if self.drop:
                continue
            take = min(len(part), max(0, 8 - len(self.pending)))
            self.pending.extend(part[:take])
            if len(self.pending) == 8 and not self.pending.startswith((b"warning:", b"note:")):
                self.drop = True
            else:
                self.pending.extend(part[take:take + 131072 - len(self.pending)])

    def finish(self) -> None:
        if self.pending.startswith((b"warning:", b"note:")):
            try:
                (sys.stderr if self.output is None else self.output).write(self.pending.decode("utf-8", "replace") + "\n")
            except (OSError, ValueError, AttributeError):
                pass
        self.pending.clear()
        self.drop = False


def _drain_stderr(stream: Any, path: Path) -> None:
    diagnostics = _Diagnostics()
    try:
        log = path.open("wb", buffering=0)
    except OSError:
        log = None
    try:
        with stream:
            while data := stream.read1(16384):
                if log is not None:
                    try:
                        log.write(data)
                    except OSError:
                        try:
                            log.close()
                        except OSError:
                            pass
                        log = None
                diagnostics.write(data)
    finally:
        diagnostics.finish()
        if log is not None:
            try:
                log.close()
            except OSError:
                pass


def _world_services(services: Sequence[str] | None, firebase_json: str | Path | None, cwd: str | Path | None, *, discover: bool = True) -> tuple[str, ...]:
    if services is not None:
        return tuple(services)
    defaults = ("auth", "firestore", "storage")
    if firebase_json is None and not discover:
        return defaults
    path = Path("firebase.json" if firebase_json is None else firebase_json)
    if cwd is not None:
        path = Path(cwd) / path
    try:
        contents = bytearray()
        if _open_regular_file(path, contents) is None:
            return defaults
        config = json.loads(contents.decode("utf-8"))
    except (OSError, ValueError):
        return defaults
    emulators = config.get("emulators") if isinstance(config, dict) else None
    if not isinstance(emulators, dict):
        return defaults
    functions = config.get("functions")
    has_functions = isinstance(functions, dict) or (isinstance(functions, list) and bool(functions))
    hosting = config.get("hosting")
    has_public = lambda site: isinstance(site, dict) and isinstance(site.get("public"), str) and bool(site.get("public"))
    has_hosting = has_public(hosting) or (isinstance(hosting, list) and bool(hosting) and all(has_public(site) for site in hosting))
    return defaults + tuple(
        name for name in ("functions", "pubsub", "database", "hosting", "appcheck")
        if isinstance(emulators.get(name), dict) and (name != "hosting" or has_hosting) and (name != "functions" or has_functions)
    )


class TestWorld:
    """Isolated fireemu daemon managed via `--ready-file` and `--owner-stdin`."""

    def __init__(
        self,
        *,
        binary_path: str | Path | None = None,
        project_id: str = "demo-fireemu",
        services: Sequence[str] | None = None,
        config_path: str | Path | None = None,
        firebase_json: str | Path | None = None,
        no_config_discovery: bool = False,
        import_dir: str | Path | None = None,
        clock_start: str | None | object = _UNSET,
        ui: bool = False,
        startup_timeout_s: float = 30.0,
        request_timeout_s: float = 80.0,
        extra_args: Sequence[str] = (),
        cwd: str | Path | None = None,
    ) -> None:
        candidate = (
            str(binary_path)
            if binary_path is not None
            else (os.environ.get("FIREEMU_BINARY_PATH") or shutil.which("fireemu"))
        )
        if not candidate or not Path(candidate).is_file():
            raise FileNotFoundError(
                "fireemu binary not found; pass binary_path=..., set FIREEMU_BINARY_PATH, or ensure `fireemu` is on PATH"
            )
        self._binary = candidate
        self.project_id = project_id
        discover = config_path is None and not no_config_discovery and not any(_config_options(extra_args))
        self._services = _world_services(services, firebase_json, cwd, discover=discover)
        self._config_path = str(config_path) if config_path is not None else None
        self._firebase_json = str(firebase_json) if firebase_json is not None else None
        self._no_config_discovery = no_config_discovery
        self._import_dir = str(import_dir) if import_dir is not None else None
        self._clock_start_explicit = clock_start is not _UNSET
        if clock_start is _UNSET:
            self._clock_start: str | None = DEFAULT_CLOCK_START
        elif clock_start is None or clock_start == "":
            self._clock_start = None
        else:
            self._clock_start = str(clock_start)
        self._ui = ui
        self._startup_timeout_s = startup_timeout_s
        self._request_timeout_s = request_timeout_s
        self._extra_args = tuple(extra_args)
        self._cwd = str(cwd) if cwd is not None else None
        self._dir = Path(tempfile.mkdtemp(prefix="fireemu-py-world-"))
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader: threading.Thread | None = None
        self._stderr_path = self._dir / "daemon.stderr.log"
        self._disposed = False
        self._has_baseline = False
        self._baseline_error: Exception | None = None
        self._checkpoint_seq = 0
        self._failure_lock = threading.Lock()
        self._failure_epoch = 0
        self._checked_failures = (0, 0, None)
        self.descriptor: dict[str, Any] = {}
        self.endpoints: dict[str, Endpoint] = {}
        self.environment: dict[str, str] = {}
        self.ui_url: str | None = None
        self.hosting_url: str | None = None
        self.clock = TestWorldClock(self)
        self._start()

    def _start(self) -> None:
        ready_file = self._dir / "ready.json"
        args = [
            self._binary,
            "up",
            "--project",
            self.project_id,
            "--only",
            ",".join(self._services),
            "--ready-file",
            str(ready_file),
            "--owner-stdin",
            "--log-verbosity",
            "quiet",
            "--firestore-port",
            "0",
            "--http-port",
            "0",
            "--storage-port",
            "0",
            "--functions-port",
            "0",
            "--eventarc-port",
            "0",
            "--tasks-port",
            "0",
            "--pubsub-port",
            "0",
            "--database-port",
            "0",
            "--logging-port",
            "0",
            "--hub-port",
            "0",
            "--ui-port",
            "auto" if self._ui else "0",
        ]
        if self._config_path is not None:
            args.extend(["--config", self._config_path])
        if self._firebase_json is not None:
            args.extend(["--firebase-json", self._firebase_json])
        if self._no_config_discovery:
            args.append("--no-config-discovery")
        if self._import_dir is not None:
            args.extend(["--import", self._import_dir])
        args.extend(
            _clock_start_args(
                clock_start=self._clock_start,
                clock_start_explicit=self._clock_start_explicit,
                cwd=self._cwd,
                config_path=self._config_path,
                firebase_json=self._firebase_json,
                no_config_discovery=self._no_config_discovery,
                extra_args=self._extra_args,
            )
        )
        if "hosting" in self._services:
            args.extend(["--hosting-port", "0"])
        args.extend(self._extra_args)

        try:
            daemon_env = {k: v for k, v in os.environ.items() if k not in _MANAGED_ENV_VARS}
            self._proc = subprocess.Popen(
                args,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=self._cwd,
                env=daemon_env,
            )
            reader = threading.Thread(target=_drain_stderr, args=(self._proc.stderr, self._stderr_path), daemon=True)
            reader.start()
            self._reader = reader
            deadline = time.monotonic() + self._startup_timeout_s
            # tmt:ignore the clock never reads the deadline's exact instant in a way a test can fix
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    reader.join(timeout=2.0)
                    self._reader = None
                    try:
                        stderr = self._stderr_path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        stderr = ""
                    raise RuntimeError(f"fireemu exited before becoming ready: {stderr}")
                if ready_file.is_file():
                    try:
                        data = json.loads(ready_file.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        time.sleep(0.01)
                        continue
                    pid = data.get("pid")
                    control_url = data.get("controlUrl")
                    control_token = data.get("controlToken")
                    if (
                        data.get("schemaVersion") == 1
                        and isinstance(pid, int)
                        and not isinstance(pid, bool)
                        and pid > 0
                        and isinstance(control_url, str)
                        and control_url
                        and isinstance(control_token, str)
                        and control_token
                    ):
                        self.descriptor = data
                        self._populate_endpoints()
                        self.control("GET", "/health/ready")
                        self._capture_baseline()
                        return
                time.sleep(0.01)
            raise TimeoutError("fireemu test world startup timed out")
        except Exception:
            self.dispose()
            raise

    def clone(self, *, name: str | None = None, functions: str | None = None) -> ClonedWorld:
        """Fork this world's current state in the same daemon."""
        body = {k: v for k, v in (("name", name), ("functions", functions)) if v}
        desc = self.control("POST", "/v1/worlds", body)
        world_id = desc.get("id") if isinstance(desc, dict) else None
        if not isinstance(world_id, str) or not world_id or world_id in (".", ".."):
            raise RuntimeError("invalid clone descriptor returned by /v1/worlds")
        try:
            return ClonedWorld(self, world_id, desc)
        except Exception:
            with contextlib.suppress(Exception):
                self.control("DELETE", "/v1/worlds/" + urllib.parse.quote(world_id, safe=""))
            raise

    def _capture_baseline(self) -> None:
        try:
            self.control(
                "POST",
                "/v1/sessions/default/snapshots",
                {"name": _BASELINE_SNAPSHOT},
            )
            self._has_baseline = True
            self._baseline_error = None
        except Exception as err:
            self._has_baseline = False
            self._baseline_error = err

    @property
    def assert_address(self) -> Endpoint | None:
        """Dedicated read-only Firestore listener, if enabled."""
        host = self.descriptor.get("firestoreAssertHost")
        return _parse_endpoint(host) if host else None

    @property
    def assert_headers(self) -> dict[str, str] | None:
        """Read-only headers for this world's main Firestore endpoint only."""
        token = self.descriptor.get("assertionToken")
        return {"x-fireemu-assertion-token": token} if token else None

    @property
    def assertion_metadata(self) -> tuple[tuple[str, str], ...] | None:
        """Per-call gRPC metadata, unavailable under productionExact or without Firestore."""
        headers = self.assert_headers
        return tuple(headers.items()) if headers else None

    def _populate_endpoints(self) -> None:
        env = dict(self.descriptor.get("environment") or {})
        self.environment = env
        self.ui_url = self.descriptor.get("uiUrl") or None
        self.hosting_url = self.descriptor.get("hostingUrl") or None
        eps: dict[str, Endpoint] = {
            "control": _parse_endpoint(self.descriptor["controlUrl"]),
        }
        for svc, var in _ENDPOINT_ENV_MAP.items():
            if var in env and env[var]:
                eps[svc] = _parse_endpoint(env[var])
        if self.hosting_url:
            eps["hosting"] = _parse_endpoint(self.hosting_url)
        self.endpoints = eps

    def control(self, method: str, path: str, body: Any = None) -> Any:
        return self._control(method, path, body, self._request_timeout_s)

    def _control(self, method: str, path: str, body: Any, timeout_s: float) -> Any:
        if self._disposed:
            raise RuntimeError("TestWorld is disposed")
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise ValueError(f"control path must be a relative path starting with '/': {path!r}")
        base = self.descriptor["controlUrl"].rstrip("/")
        base_parsed = urllib.parse.urlparse(base)
        url = urllib.parse.urljoin(base + "/", path.lstrip("/"))
        target_parsed = urllib.parse.urlparse(url)
        if (target_parsed.scheme, target_parsed.netloc) != (base_parsed.scheme, base_parsed.netloc):
            raise ValueError(f"control path resolves outside control origin: {path!r}")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.descriptor['controlToken']}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with _CONTROL_OPENER.open(req, timeout=timeout_s) as resp:
                raw = resp.read()
                return json.loads(raw.decode("utf-8")) if raw else None
        except urllib.error.HTTPError as err:
            payload = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"fireemu control {method} {path} failed ({err.code}): {payload}") from err

    def await_idle(self, *, scope: str = "runnable", timeout_seconds: int = 20, fail_on_error: bool = False) -> dict[str, Any]:
        if scope not in ("runnable", "all"):
            raise ValueError(f"scope must be 'runnable' or 'all', got {scope!r}")
        if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not (0 <= timeout_seconds <= 600):
            raise ValueError("timeout_seconds must be an integer between 0 and 600")
        if not isinstance(fail_on_error, bool):
            raise TypeError("fail_on_error must be a boolean")
        path = "/v1/sessions/default/functions"
        with self._failure_lock:
            epoch = self._failure_epoch
        idle = self._control(
            "POST",
            "/v1/sessions/default:awaitIdle",
            {"scope": scope, "timeoutSeconds": timeout_seconds},
            _await_idle_request_timeout(self._request_timeout_s, timeout_seconds),
        )

        if "functions" in self.endpoints:
            after = idle.get("status") if isinstance(idle, dict) else None
            idle_dead = None
            if not isinstance(after, dict):
                if not fail_on_error:
                    return idle
                after = self.control("GET", path)
                idle_dead = idle.get("deadLettered") if isinstance(idle, dict) else None
            dead = after.get("deadLettered")
            if idle_dead is not None:
                dead = max(dead or 0, idle_dead)
            failed = (after.get("tasks") or {}).get("failedTotal")
            with self._failure_lock:
                if epoch != self._failure_epoch:
                    return idle
                prev_dead, prev_failed, prev_epoch = self._checked_failures
                daemon_epoch = after.get("epoch")
                known = daemon_epoch is not None and prev_epoch is not None
                if known and daemon_epoch < prev_epoch:
                    return idle
                if fail_on_error and after.get("restartPaused") is True:
                    raise RuntimeError("Functions runner unavailable during await_idle (restartPaused: true)")
                newer = known and daemon_epoch > prev_epoch
                if newer:
                    prev_failed = 0
                if dead is None:
                    dead = prev_dead
                if failed is None:
                    failed = prev_failed
                if (newer or daemon_epoch is None) and dead < prev_dead:
                    prev_dead = 0
                if daemon_epoch is None and failed < prev_failed:
                    prev_failed = 0
                events, tasks = dead - prev_dead, failed - prev_failed
                self._checked_failures = (max(dead, prev_dead), max(failed, prev_failed), daemon_epoch if daemon_epoch is not None else prev_epoch)
            if fail_on_error and (events > 0 or tasks > 0):
                raise RuntimeError(f"background functions failed during await_idle: {max(events, 0)} dead-lettered event(s), {max(tasks, 0)} failed task(s)")
        return idle

    def reset_state(self) -> TestWorld:
        if not self._has_baseline:
            detail = f" ({self._baseline_error})" if self._baseline_error is not None else ""
            raise RuntimeError(
                f"TestWorld cannot reset_state: startup baseline snapshot was not captured{detail}"
            ) from self._baseline_error
        return self.restore(_BASELINE_SNAPSHOT)

    def rebaseline(self) -> TestWorld:
        """Atomically recapture the startup baseline snapshot after suite-level setup."""
        self.control("POST", "/v1/sessions/default/snapshots", {"name": _BASELINE_SNAPSHOT})
        self._has_baseline = True
        self._baseline_error = None
        return self

    def checkpoint(self, name: str | None = None) -> str:
        if name is None:
            self._checkpoint_seq += 1
            resolved = f"cp-{self._checkpoint_seq}-{uuid.uuid4().hex[:8]}"
        else:
            resolved = str(name)
        if not resolved or resolved == _BASELINE_SNAPSHOT:
            raise ValueError("checkpoint name must be a non-empty non-reserved string")
        self.control("POST", "/v1/sessions/default/snapshots", {"name": resolved})
        return resolved

    def restore(self, name: str) -> TestWorld:
        if not name:
            raise ValueError("checkpoint name must be non-empty")
        encoded = urllib.parse.quote(name, safe="")
        self.control("POST", f"/v1/sessions/default/snapshots/{encoded}:restore", {"waitForFunctions": True})
        with self._failure_lock:
            self._failure_epoch += 1
            self._checked_failures = (0, 0, None)
        return self

    def delete_checkpoint(self, name: str) -> None:
        if not name or name == _BASELINE_SNAPSHOT:
            raise ValueError("checkpoint name must be a non-empty non-reserved string")
        encoded = urllib.parse.quote(name, safe="")
        self.control("DELETE", f"/v1/sessions/default/snapshots/{encoded}")

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run a subprocess routed to this TestWorld's emulator endpoints."""
        if self._disposed:
            raise RuntimeError("TestWorld is disposed")
        merged_env = {k: v for k, v in os.environ.items() if k not in _MANAGED_ENV_VARS}
        if env:
            for k, v in env.items():
                if k not in _MANAGED_ENV_VARS:
                    merged_env[k] = v
        merged_env.update(self.environment)
        return subprocess.run(
            list(argv),
            cwd=str(cwd) if cwd is not None else self._cwd,
            env=merged_env,
            text=True,
            capture_output=True,
            check=check,
            timeout=timeout,
        )

    @contextlib.contextmanager
    def apply_env(self) -> Iterator[dict[str, str]]:
        """Temporarily apply this world's emulator environment variables to os.environ."""
        managed_keys = _MANAGED_ENV_VARS | set(self.environment.keys())
        previous = {k: os.environ.get(k) for k in managed_keys}
        for k in managed_keys:
            if k not in self.environment:
                os.environ.pop(k, None)
        os.environ.update(self.environment)
        try:
            yield dict(self.environment)
        finally:
            for k, old in previous.items():
                if old is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old

    def dispose(self) -> None:
        if self._disposed:
            return
        self._disposed = True
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except OSError:
                pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
            if self._reader is not None:
                self._reader.join(timeout=2.0)
        shutil.rmtree(self._dir, ignore_errors=True)

    def __enter__(self) -> TestWorld:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.dispose()


class ClonedWorld(TestWorld):
    """A borrowed daemon session with its own endpoints and reset baseline."""

    def __init__(self, parent: TestWorld, world_id: str, desc: dict[str, Any]) -> None:
        endpoints = desc.get("endpoints")
        control = endpoints.get("control") if isinstance(endpoints, dict) else None
        token = desc.get("controlToken")
        if not isinstance(control, str) or not control or not isinstance(token, str) or not token:
            raise RuntimeError("invalid clone descriptor returned by /v1/worlds")
        url = control if "://" in control else "http://" + control
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise RuntimeError("invalid clone control URL")
        self.id = world_id
        self._parent = parent
        self._close_lock = threading.Lock()
        self._disposed = False
        self._checkpoint_seq = 0
        self._failure_lock = threading.Lock()
        self._failure_epoch = 0
        self._checked_failures = (0, 0, None)
        self._request_timeout_s = parent._request_timeout_s
        self._cwd = parent._cwd
        self.project_id = desc.get("projectId") or parent.project_id
        self.descriptor = dict(desc, controlUrl=url.rstrip("/"))
        self._populate_endpoints()
        for service, address in endpoints.items():
            if address:
                self.endpoints[service] = _parse_endpoint(address)
        self.sdk_config = json.loads(self.environment.get("FIREBASE_CONFIG", "{}"))
        self.sdk_config.setdefault("projectId", self.project_id)
        self.clock = TestWorldClock(self)
        self._capture_baseline()

    def _control(self, method: str, path: str, body: Any, timeout_s: float) -> Any:
        if self._parent._disposed:
            raise RuntimeError("parent TestWorld is disposed")
        return super()._control(method, path, body, timeout_s)

    def dispose(self) -> None:
        with self._close_lock:
            if not self._disposed and not self._parent._disposed:
                try:
                    self._parent.control("DELETE", "/v1/worlds/" + urllib.parse.quote(self.id, safe=""))
                except Exception:
                    if not self._parent._disposed:
                        raise
            self._disposed = True

    close = dispose

    def __enter__(self) -> ClonedWorld:
        return self

    def clock_get(self) -> dict[str, Any]:
        return self.clock.get()

    def clock_freeze(self) -> dict[str, Any]:
        return self.clock.freeze()

    def clock_resume(self) -> dict[str, Any]:
        return self.clock.resume()

    def clock_advance(self, milliseconds: int) -> dict[str, Any]:
        return self.clock.advance(milliseconds)

    def clock_advance_to(self, instant: str) -> dict[str, Any]:
        return self.clock.advance_to(instant)

    def clock_run_due(self, budget: int = 1000) -> dict[str, Any]:
        return self.clock.run_due(budget)

    def clock_set(self, instant: str, *, allow_backwards: bool = False) -> dict[str, Any]:
        return self.clock.set(instant, allow_backwards=allow_backwards)


def create_test_world(**kwargs: Any) -> TestWorld:
    return TestWorld(**kwargs)
