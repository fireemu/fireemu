"""Compare RTDB import, refusal order and body transport with fireemu 0.80.0."""
import csv
import http.client
import json
import re
from pathlib import Path
import socket
import sys
import subprocess
import tempfile

from rtdb_filtered_events import OWNER, PROJECT, ROWS, SETTINGS, running

LIMIT = 256 << 20
wide = "{" + "".join(f'"a":{{".p{i}":1}},' for i in range(20000)) + '"a":0}'
imports = {PROJECT: '{"n":null,"n":1,"o":{},"o":2,"a":[],"a":3}', PROJECT+"-wide": wide}
bodies = {"forbidden": '{"a.b":1}', "nested": '{"a":{"#":1}}', "lone": '{".value":null}',
          "duplicate": '{"a":null,"a":1}', "wide": wide}


def transport(address, framing, data, repeats=1):
    with socket.create_connection(("127.0.0.1", int(address.split(":")[1])), timeout=30) as peer:
        peer.sendall(f"PUT {ROWS} HTTP/1.1\r\nHost: {address}\r\n{framing}\r\n\r\n".encode())
        for _ in range(repeats):
            peer.sendall(data)
        if repeats > 1:
            peer.sendall(b"0")
        else:
            peer.shutdown(socket.SHUT_WR)
        with http.client.HTTPResponse(peer) as response:
            response.begin()
            return response.status, response.getheader("Content-Type"), response.read()


def exercise(address, profile):
    def send(method, path, body=None, headers=OWNER):
        conn = http.client.HTTPConnection(address, timeout=30)
        try:
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            data = response.read()
            if response.status == 200 and method == "POST":
                name = json.loads(data)["name"]
                if not isinstance(name, str) or not re.fullmatch(r"[-_A-Za-z0-9]{20}", name):
                    raise AssertionError("Invalid push ID")
                parent, query = path.split(".json?", 1)
                status, stored = send("GET", f"{parent}/{name}.json?{query}")
                if status != 200 or json.loads(stored) != json.loads(body):
                    raise AssertionError("POST push ID did not resolve to the submitted value")
                data = send("GET", path)[1]
                data = sorted(json.dumps(v, sort_keys=True) for v in json.loads(data).values())
            return response.status, data
        finally:
            conn.close()

    for ns in imports:
        yield send("GET", "/.json?ns="+ns)
    posted = send("POST", ROWS, '{"sentinel":42}')
    if posted[0] != 200:
        raise AssertionError("Expected a successful POST")
    yield posted
    with open("verification/pict/ref0800.tsv") as table:
        for row in csv.DictReader(table, delimiter="\t"):
            if row["Profile"] == profile:
                seed = send("PUT", ROWS, '{"old":1}')
                if seed[0] != 200:
                    raise AssertionError((profile, row, seed))
                yield send(row["Method"], ROWS, bodies[row["Body"]])
                if row["Method"] == "PUT" or row["Body"] not in ("duplicate", "wide"):
                    yield send("GET", ROWS)
    root = f"/.json?ns={PROJECT}"
    sentinel = {"sentinel": True}
    for size, expected_status in ((767, 200), (768, 400)):
        seeded = send("PUT", root, json.dumps(sentinel))
        if seeded[0] != 200:
            raise AssertionError((profile, size, seeded))
        yield seeded
        value = {"k" * size: 1}
        written = send("PUT", root, json.dumps(value))
        if written[0] != expected_status:
            raise AssertionError((profile, size, written))
        yield written
        stored = send("GET", root)
        expected = value if expected_status == 200 else sentinel
        if stored[0] != 200 or json.loads(stored[1]) != expected:
            raise AssertionError((profile, size, stored))
        yield stored
    for headers in ({}, OWNER):
        yield send("PUT", SETTINGS, '{"rules":', headers)
    yield send("PUT", SETTINGS, '{"rules":{".read":true}}')
    yield send("GET", SETTINGS)
    yield transport(address, "Transfer-Encoding: chunked", b"z\r\n")
    yield transport(address, f"Content-Length: {LIMIT+1}", b"x")
    yield transport(address, f"Content-Length: {LIMIT+1}", b" " * (1 << 20), 256)


def rejected_imports(binary, profile):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        config = root / "config.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile}))
        snapshot = root / "snapshot"
        data = snapshot / "database_export"
        data.mkdir(parents=True)
        ready = root / "ready"
        (snapshot / "firebase-export-metadata.json").write_text('{"version":"1","database":{"path":"database_export"}}')
        for text in (bodies["lone"], bodies["forbidden"], "{"):
            (data / f"{PROJECT}.json").write_text(text)
            result = subprocess.run([binary, "up", "--config", str(config), "--project", PROJECT, "--only", "database",
                                     "--database-port", "0", "--owner-stdin", "--ready-file", str(ready),
                                     "--import", str(snapshot)], capture_output=True, input="", text=True, timeout=15)
            if result.returncode != 1 or ready.exists():
                raise AssertionError(result)
            yield result.stderr.replace(directory, "<root>")


def main():
    for profile in ("strict", "emulator"):
        results = []
        for binary, reference in zip(sys.argv[1:3], (True, False)):
            with running(Path(binary).resolve(), reference, profile, None, imports) as address:
                results.append(list(exercise(address, profile)))
            results[-1].extend(rejected_imports(binary, profile))
        if len(results[0]) != len(results[1]):
            raise AssertionError((profile, len(results[0]), len(results[1])))
        for index, (rust, native) in enumerate(zip(*results)):
            if rust != native:
                raise AssertionError((profile, index, rust, native))
        print(f"{profile}: {len(results[0])} RTDB comparisons, 0 differences")


if __name__ == "__main__":
    main()
