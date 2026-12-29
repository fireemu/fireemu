"""Invocation frames: checked against the manifest, run on their own thread, answered with a result."""

import base64
import datetime
import json
import time
import os
import threading

import flask
from cloudevents.http import from_http

from .events import (
    auth_request,
    database_request,
    eventarc_request,
    firestore_request,
    pubsub_request,
    remote_config_request,
    storage_request,
)
from .request_view import delivery_request
from .diagnostics import ASYNC_HANDLER, describe, is_async_handler
from .environment import EnvironmentGate
from .framing import FrameWriter
from .scheduler import SchedulerFailure, deliver_schedule

MAX_ACTIVE_INVOCATIONS = 4096
_MAX_ERROR_CHARS = 4096
_MAX_DIAGNOSTIC_CHARS = 256 * 1024

# Trigger types that arrive as an `invoke` frame whose function takes a CloudEvent, and the adapter that builds the request
# (headers and body) that delivers it.
_CLOUD_EVENTS = {
    "firestore": firestore_request,
    "pubsub": pubsub_request,
    "storage": storage_request,
    "eventarc": eventarc_request,
    "database": database_request,
    "remoteConfig": remote_config_request,
    "auth": auth_request,
}
# A Gen2 scheduled function is an HTTP function: the SDK wrapper takes the scheduler's request.
_TRIGGERS = frozenset((*_CLOUD_EVENTS, "schedule", "tasks"))


def _deliver(trigger: str, function, event, raw_data: str | None = None) -> None:
    if trigger == "schedule":
        deliver_schedule(function, event.get("data") if isinstance(event, dict) else None)
    else:
        delivery = _CLOUD_EVENTS[trigger](event, raw_data)
        # As functions-framework does: the function runs inside the request that delivers the event. The event is built
        # from the encoding the adapters have always used; the request shows the layout the recorded delivery had.
        with delivery_request(delivery.headers, delivery.request_body, event):
            function(from_http(delivery.headers, delivery.event_body))


# What `FUNCTION_SIGNATURE_TYPE` says for each (the Node runner's `signatureType`).
_SIGNATURE_TYPES = {"schedule": "http", "tasks": "http"}


_TASK_APP = flask.Flask("fireemu-tasks")


def _task_eta(schedule):
    instant = datetime.datetime.fromisoformat(schedule.replace("Z", "+00:00"))
    delta = instant - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    micros = delta // datetime.timedelta(microseconds=1)
    seconds, fraction = divmod(abs(micros), 1_000_000)
    return f"{'-' if micros < 0 else ''}{seconds}.{fraction:06d}"


def _task_authorization(identity, issued):
    email = identity["serviceAccountEmail"]
    subject = 1
    for byte in email.encode():
        subject = (subject * 1_099_511_628_211 + byte) % (1 << 64)
    claims = {"aud": identity["audience"], "email": email, "email_verified": True,
              "exp": issued + 3600, "iat": issued, "iss": "https://accounts.google.com",
              "sub": str(subject % 10**19).zfill(20)}

    def encode(value):
        raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    header = encode({"alg": "none", "typ": "JWT"})
    return f"Bearer {header}.{encode(claims)}."


def _deliver_task(function, message: dict, spec: dict) -> int:
    event = message["event"]
    region = event.get("region", spec.get("region", "us-central1"))
    project = os.environ.get("GCLOUD_PROJECT", "")
    name = spec["name"]
    strict = message.get("taskStrict")
    headers = {
        "content-type": "application/json",
        "x-cloudtasks-queuename": name if strict else f"queue:{project}-{region}-{name}",
        "x-cloudtasks-taskname": event["id"],
        "x-cloudtasks-taskretrycount": str(max(0, message.get("attempt", 1) - 1)),
        "x-cloudtasks-taskexecutioncount": str(message.get("taskExecutionCount", 0)),
    }
    if event.get("scheduleTime"):
        headers["x-cloudtasks-tasketa"] = _task_eta(event["scheduleTime"]) if strict else event["scheduleTime"]
    if strict:
        headers["user-agent"] = "Google-Cloud-Tasks"
        if message.get("attempt", 1) > 1 or "taskPreviousResponse" in message or "taskRetryReason" in message:
            headers["x-cloudtasks-taskretryreason"] = message.get("taskRetryReason", "")
    if "taskPreviousResponse" in message:
        headers["x-cloudtasks-taskpreviousresponse"] = str(message["taskPreviousResponse"])
    for key, value in (event.get("headers") or {}).items():
        key = key.lower()
        if strict and (key == "user-agent" or key.startswith(("x-google-", "x-appengine-"))):
            continue
        if not key.startswith(("x-fireemu-", "x-cloudtasks-")) and key not in ("host", "content-length", "transfer-encoding"):
            headers[key] = value
    if strict and event.get("oidc"):
        headers["authorization"] = _task_authorization(event["oidc"], message.get("taskEpochSeconds", int(time.time())))
    body = base64.b64decode(event["body"], validate=True)
    with _TASK_APP.test_request_context("/", method="POST", headers=headers, data=body):
        response = _TASK_APP.make_response(function(flask.request._get_current_object()))
        return response.status_code


def _bound(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


class Dispatcher:
    """Runs `invoke` frames against the functions the manifest serves."""

    def __init__(
        self,
        functions: dict,
        manifest: dict,
        writer: FrameWriter,
        gate: EnvironmentGate | None = None,
        fixed_identity: bool = False,
    ):
        self._gate = gate if gate is not None else EnvironmentGate({})
        self._fixed_identity = fixed_identity
        self._functions = functions
        self._specs = {spec["name"]: spec for spec in manifest["functions"]}
        self._writer = writer
        self._active = 0
        self._lock = threading.Condition()

    def _check(self, message: dict) -> tuple[dict, object]:
        spec = self._specs.get(message["function"])
        if spec is None:
            raise LookupError("unknown function")
        if "entryPoint" in message and message["entryPoint"] != spec["entryPoint"]:
            raise LookupError("entry point does not match the function manifest")
        trigger = spec["trigger"]["type"]
        if message["trigger"] != trigger or trigger not in _TRIGGERS:
            raise LookupError("trigger does not match the function manifest")
        function = self._functions.get(spec["entryPoint"])
        if not callable(function):
            raise LookupError("missing function entry point")
        return spec, function

    def drain(self):
        with self._lock:
            self._lock.wait_for(lambda: self._active == 0)

    def reserve(self) -> bool:
        with self._lock:
            if self._active >= MAX_ACTIVE_INVOCATIONS:
                return False
            self._active += 1
            return True

    def start(self, message: dict) -> None:
        """Runs one invoke frame on a new thread; the caller has reserved a slot with `reserve`."""
        received_ns = time.monotonic_ns()
        threading.Thread(target=self._run, args=(message, received_ns), daemon=True, name=f"invoke-{message['invocationId']}").start()

    @staticmethod
    def _task_timeout_error(message: dict, metadata: dict | None, received_ns: int) -> tuple[str, str] | None:
        budget = message.get("taskTimeoutMs")
        if budget is not None and time.monotonic_ns() - received_ns >= budget * 1_000_000:
            if metadata is not None:
                metadata["taskTimedOut"] = True
                if message.get("taskStrict"):
                    metadata["taskStatus"] = 504
            error = "task function execution timed out" if message.get("taskFunctionLimited") else "task dispatch deadline exceeded"
            return error, error
        return None

    def _deliver_held(self, message: dict, metadata: dict | None = None, received_ns: int | None = None) -> tuple[str, str] | None:
        """Runs the invocation and returns `(diagnostic, text)` of its failure, or None.

        The failure is described here, inside the gate: turning an exception into text can run user code
        (`__str__`), and after the invocation leaves the gate another invocation's secrets may be present.
        """
        if received_ns is None:
            received_ns = time.monotonic_ns()
        try:
            spec, function = self._check(message)
        except BaseException as error:  # not user code, but a malformed frame: still answered, never raised
            return describe(error)
        if is_async_handler(function):
            return ASYNC_HANDLER, ASYNC_HANDLER
        with self._gate.hold(spec.get("platformOptions", {}).get("secrets")):
            try:
                if not self._fixed_identity:
                    # One process serves the whole codebase, so these name the invocation that started most
                    # recently, not a fixed target (the design memo, section 5). A dedicated runner has them from
                    # its spawn.
                    os.environ["FUNCTION_TARGET"] = spec["entryPoint"]
                    os.environ["FUNCTION_SIGNATURE_TYPE"] = _SIGNATURE_TYPES.get(message["trigger"], "cloudevent")
                    os.environ["K_SERVICE"] = spec["name"]
                if message["trigger"] == "tasks":
                    timed_out = self._task_timeout_error(message, metadata, received_ns)
                    if timed_out is not None:
                        return timed_out
                    status = _deliver_task(function, message, spec)
                    timed_out = self._task_timeout_error(message, metadata, received_ns)
                    if timed_out is not None:
                        return timed_out
                    if metadata is not None:
                        metadata["taskStatus"] = status
                    if not 200 <= status < 300:
                        error = f"task function answered HTTP {status}"
                        return error, error
                    return None
                _deliver(message["trigger"], function, message["event"], message.get("rawEventData"))
            except BaseException as error:  # a SystemExit in user code must still answer the daemon
                if message.get("trigger") == "tasks":
                    timed_out = self._task_timeout_error(message, metadata, received_ns)
                    if timed_out is not None:
                        return timed_out
                diagnostic, text = describe(error)
                # A scheduled attempt the SDK wrapper answered 500 has been logged by the SDK; its status is the news.
                return (str(error) if isinstance(error, SchedulerFailure) else diagnostic), text
        return None

    def _run(self, message: dict, received_ns: int | None = None) -> None:
        invocation = message["invocationId"]
        try:
            metadata = {}
            failure = self._deliver_held(message, metadata, received_ns)
            if failure is None:
                result = {"type": "result", "invocationId": invocation, "ok": True}
            else:
                diagnostic, text = failure
                self._send_log("error", diagnostic, invocation, message["function"])
                result = {"type": "result", "invocationId": invocation, "ok": False, "error": _bound(text, _MAX_ERROR_CHARS)}
            self._writer.write({**result, **metadata})
        finally:
            with self._lock:
                self._active -= 1
                self._lock.notify_all()

    def _send_log(self, level: str, text: str, invocation: str, function: str) -> None:
        try:
            self._writer.write(
                {
                    "type": "log",
                    "level": level,
                    "message": _bound(text, _MAX_DIAGNOSTIC_CHARS),
                    "invocationId": invocation,
                    "functionName": function,
                    "user": False,
                }
            )
        except Exception:  # a diagnostic can never suppress the result
            pass
