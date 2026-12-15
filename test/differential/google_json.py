"""Pin Remote Config refusal quoting separately from standalone renderer conformance."""
import json
from pathlib import Path
import sys
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

import remote_config as rc


def exercise(state, _port):
    base = state["controlUrl"].split("/v1", 1)[0].rstrip("/") + rc.BASE + rc.ADMIN
    headers = {"Authorization": "Bearer " + state["controlToken"], "Content-Type": "application/json"}
    result = {}
    for label, text in (("quote", 'a"b'), ("newline", "a\nb")):
        for name, suffix, body in [
            ("key", "?validateOnly=true", {text: 0}),
            ("enum", "?validateOnly=true", {"parameters": {"a": {"valueType": text}}}),
            ("format", ":downloadDefaults?format=" + quote(text), None),
            ("version", "?versionNumber=" + quote(text), None),
        ]:
            data = None if body is None else json.dumps(body).encode()
            req = Request(base + suffix, data, headers, method="GET" if data is None else "PUT")
            if data is not None:
                req.add_header("If-Match", "*")
            try:
                reply = urlopen(req, timeout=5)
            except HTTPError as error:
                reply = error
            with reply:
                result[name + "/" + label] = (reply.status, json.load(reply))
    return result


def main():
    pins = json.loads(Path(__file__).with_name("google_json_known_differences.json").read_text())
    with patch.object(rc, "exercise", exercise):
        reference = rc.sample(Path(sys.argv[2]).resolve(), True)
        native = rc.sample(Path(sys.argv[1]).resolve(), False)
    changed = {key for key in reference if native[key] != reference[key]}
    if changed != set(pins["cases"]):
        raise AssertionError(("unexpected or stale", changed ^ set(pins["cases"])))
    for key in reference:
        template = pins["templates"][key.split("/")[0]]
        text = pins["inputs"][key.split("/")[1]]
        native_text = '"' + text + '"' if key in changed else json.dumps(text)
        for actual, quoted in [(reference[key], json.dumps(text)), (native[key], native_text)]:
            message = template["message"].replace("{}", quoted)
            violation = {"field": template["field"], "description": message}
            detail = {"@type": "type.googleapis.com/google.rpc.BadRequest", "fieldViolations": [violation]}
            expected = {"code": 400, "message": message, "status": "INVALID_ARGUMENT", "details": [detail]}
            if actual != (400, {"error": expected}):
                raise AssertionError(("changed refusal", key))
    print(f"Remote Config quoting: {len(reference)} cases, {len(changed)} pinned, 0 unexpected or stale")


if __name__ == "__main__":
    main()
