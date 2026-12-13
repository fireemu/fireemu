"""Compare RTDB long polling with fireemu 0.79.3 over HTTP."""

import argparse
import base64
import csv
import http.client
import json
import random
import re
import select
from pathlib import Path
from urllib.parse import urlencode

from rtdb_filtered_events import OWNER, PROJECT, ROWS, SETTINGS, request, running


def encode(data):
    return base64.urlsafe_b64encode(data.encode()).decode().replace("=", ".")


def action(number, name, body):
    return json.dumps({"t": "d", "d": {"r": number, "a": name, "b": body}}, ensure_ascii=False)


def exercise(address):
    records = []

    def collect(connection):
        try:
            response = connection.getresponse()
            body = response.read().decode()
            normalized = body.replace(address, "HOST")
            normalized = re.sub(r"('start','\d+',')[a-zA-Z0-9]{10}'", r"\1PASSWORD'", normalized)
            normalized = re.sub(r'"(ts|expires)":\d+', r'"\1":0', normalized)
            records.append((response.status, response.getheader("Content-Type"),
                            response.getheader("Access-Control-Allow-Origin"), response.getheader("Cache-Control"),
                            normalized))
            return body
        finally:
            connection.close()

    def send(query, method="GET"):
        connection = http.client.HTTPConnection(address, timeout=5)
        connection.request(method, "/.lp?" + query)
        return connection

    def query(params, method="GET"):
        return collect(send(urlencode(params), method))

    def start():
        body = query(dict(start="t", cb="003", ns=PROJECT, v=5))
        match = re.search(r"pLPCommand\('start','(\d+)','([a-zA-Z0-9]{10})'\);", body)
        assert match and '"ts":' in body and address in body, body
        return dict(id=match[1], pw=match[2])

    table = Path(__file__).resolve().parents[2] / "verification/pict/rtdb_lp.tsv"
    with table.open() as rows:
        for row in csv.DictReader(rows, delimiter="\t"):
            value = {"valid": "007", "invalid": "a!", "overflow": "2147483648", "empty": ""}[row["value"]]
            params = dict(id=value, pw=value, cb=value, ns=PROJECT, v=5, ser=17, p0="ignored")
            if row["route"] != "poll":
                params[row["route"]] = "t"
            query(params, row["method"])
    for raw in ("start&v=4&cb=2147483647", "start&v=5&ns=bad%21", "disconn&pw=%zz",
                "dframe&id=-2147483648&pw=", "dframe&id=1&pw=abc&disconn", "start&cb=4&cb=&dframe"):
        collect(send(raw))

    session = start()
    query(dict(session, pw="wrong"))
    query(dict(session, pw="wrong", disconn="t"))
    ping = encode('{"t":"c","d":{"t":"p"}}')
    held = send(urlencode(dict(session, seg0=1, ts0=2, d0=ping[7:])))
    # Give the first request time to reach the server before the replacement arrives.
    assert not select.select([held.sock], [], [], 0.2)[0]
    query(dict(session, seg0=0, ts0=2, d0=ping[:7], seg1=1, ts1=2, d1="ignored"))
    collect(held)
    seq = 2

    def poll(*messages):
        nonlocal seq
        params = dict(session, ser=seq)
        for i, message in enumerate(messages):
            params.update({f"seg{i}": seq, f"ts{i}": 1, f"d{i}": encode(message)})
            seq += 1
        return query(params)

    poll(action(1, "s", {"c": {"sdk": 1}}), action(2, "auth", {"cred": "invalid"}))
    poll(action(3, "gauth", {"cred": "owner"}), action(4, "unauth", {}))
    poll(action(5, "p", {"p": "rows", "d": 1}), action(6, "q", {"p": "rows", "h": ""}))
    held = send(urlencode(session))
    request(address, "PUT", ROWS, "2", OWNER)
    collect(held)
    request(address, "PUT", ROWS, json.dumps("a" * 18000), OWNER)
    assert "a" * 18000 in poll(action(7, "n", {"p": "rows"}))
    rng = random.Random(793)
    for i in range(8):
        poll(action(10 + i, "m", {"p": "rows", "d": {"x": rng.randrange(100), "y": "火"}}))
    poll(action(20, "om", {"p": "rows", "d": {"y": 2}}), action(21, "oc", {"p": "rows"}))
    poll(action(22, "o", {"p": "rows", "d": 9}))
    held = send(urlencode(session))
    assert not select.select([held.sock], [], [], 0.2)[0]
    assert query(dict(session, disconn="t")) == "<!-- -->"
    assert collect(held) == ""
    query(session)
    records.append(request(address, "GET", ROWS, headers=OWNER))
    assert records[-1] == b"9"
    session = start()
    seq = 0
    poll(action(26, "q", {"p": "rows", "h": ""}))
    writer = start()
    for number in range(2):
        query(dict(writer, seg0=number, ts0=0, d0=encode(action(27 + number, "p", {"p": "rows", "d": number}))))
    queued = poll(action(29, "g", {"p": "rows"}))
    assert queued.index('"d":0') < queued.index('"d":1') < queued.index('"r":29')
    query(dict(writer, disconn="t"))
    query(dict(session, disconn="t"))
    for bad in ("!", "_w..", "A", "AAAA=", "A.B."):
        session = start()
        query(dict(session, seg0=0, ts0=1, d0=bad))
        assert records[-1][0] == 400
        assert "pLPCommand('close');" in query(session)
    session = start()
    seq = 0
    poll(action(23, "q", {"p": "rows", "t": None}))
    query(session)
    session = start()
    seq = 0
    poll(action(24, "q", {"p": "rows", "h": ""}))
    request(address, "PUT", SETTINGS, '{"rules":{".read":false,".write":false}}', OWNER)
    poll(action(25, "g", {"p": "rows"}))
    query(dict(session, disconn="t"))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    for profile in ("emulator", "strict"):
        with running(args.reference.resolve(), True, profile, args.portctl) as address:
            expected = exercise(address)
        with running(args.native.resolve(), False, profile, args.portctl) as address:
            actual = exercise(address)
        assert len(actual) == len(expected)
        for i, record in enumerate(expected):
            assert actual[i] == record, (profile, i, str(actual[i])[:400], str(record)[:400])
        print(f"{profile}: {len(actual)} RTDB long-poll records match")


if __name__ == "__main__":
    main()
