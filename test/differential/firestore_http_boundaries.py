"""Check half-close delivery and oversized rules diagnostics against the pinned daemon."""
import json
from pathlib import Path
import re
import socket
import sys

from firestore_rules_compile_errors import DOCS, PROJECT, daemon, load


def pipeline(host, tail):
    with socket.create_connection(host.rsplit(":", 1), timeout=5) as peer:
        peer.sendall((f"POST {DOCS}:beginTransaction HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}"
                      f"GET {DOCS}/missing/none HTTP/1.1\r\nHost: {tail}").encode())
        peer.shutdown(socket.SHUT_WR)
        with peer.makefile("rb") as stream:
            return [int(code) for code in re.findall(rb"HTTP/1.1 (\d{3}) ", stream.read())]


def observe(binary, reference):
    with daemon(binary, "emulator", reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        responses = pipeline(host, "localhost\r\n\r\n")
        # An incomplete tail after the transaction must neither dispatch nor stall EOF.
        if not reference and pipeline(host, "") != [200]:
            raise AssertionError("Incomplete GET produced an extra response")
        names = [f"veryLongFunctionIdentifier{i}" for i in range(23)]
        functions = "".join(f"function {name}() {{ return {callee}(); }} " for name, callee in zip(names, names[1:]))
        source = ("service cloud.firestore { match /databases/{db}/documents { " + functions
                  + f"function {names[-1]}() {{ return true; }} match /probe/{{id}} {{ allow get: if {names[0]}(); }} }} }}")
        status, body = load(host, f"/emulator/v1/projects/{PROJECT}:securityRules", ready["controlToken"], source)
        if status != 400 or body["error"]["status"] != "INVALID_ARGUMENT":
            raise AssertionError("Expected a rules compilation error")
        prefix = "Error compiling rules:\nL1:61 Maximum allowed call depth of 20 is reached"
        variants = {prefix + ".": "bounded", prefix + " for [" + "->".join(names[:21]) + "] call stack.": "full"}
        short = source.replace("veryLongFunctionIdentifier", "f")
        code, result = load(host, f"/emulator/v1/projects/{PROJECT}:securityRules", ready["controlToken"], short)
        calls = "->".join(f"f{i}" for i in range(21))
        if code != 400 or result["error"]["message"] != f"{prefix} for [{calls}] call stack.":
            raise AssertionError("A short call stack must retain its caller names")
        return {"pipeline": responses, "call_depth": variants[body["error"]["message"]]}


def main(native, rust):
    known = json.loads(Path(__file__).with_name("firestore_http_boundaries_known.json").read_text())
    actual = observe(native, False)
    expected = observe(rust, True)
    observed = {k: [actual[k], expected[k]] for k in actual if actual[k] != expected[k]}
    if observed != {k: v["results"] for k, v in known.items()} or any(not v["reason"].strip() for v in known.values()):
        raise AssertionError(observed)
    print(f"Firestore HTTP boundaries: {len(actual) + 2} cases, {len(observed)} pinned, 0 unexplained")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
