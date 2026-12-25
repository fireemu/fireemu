"""固定時計で状態を置換した後のWebChannel再接続を検査する。"""

import base64
import csv
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from firestore_listen_query import ROOT, query_target
from firestore_webchannel_document import (
    DATABASE, Subscription, add_target, boundary, daemon, documents, event_sequence, request,
    resume_finished, set_value, target_change, value,
)


def instant(stamp):
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def exercise(binary, profile, operation, kind, scope):
    def listen_target():
        if scope == "query":
            return query_target(ROOT, {"from": [{"collectionId": "items"}]})
        return add_target()

    with daemon(binary, profile, False) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]

        def control(path, body="{}"):
            status, _, data = request(urlsplit(ready["controlUrl"]).netloc, "POST",
                                      "/v1/sessions/default/" + path, body, token=ready["controlToken"])
            assert status == 200, (status, data)

        set_value(host, 1)
        original = Subscription(host, listen_target())
        saved = original.until(resume_finished)
        if operation == "restore":
            control("snapshots", '{"name":"saved"}')
        set_value(host, 2)
        set_value(host, 3)
        recent = Subscription(host, listen_target()).until(resume_finished)
        before = recent[-1]["targetChange"]
        # 復元時には同じ版のトークンを使い、世代の判定漏れも検出する。
        issued = saved if operation == "restore" else recent
        token = issued[-1 if scope == "query" else -2]["targetChange"]["resumeToken"]
        if operation == "clear":
            status, _, data = request(host, "DELETE", "/emulator/v1/" + DATABASE + "/documents")
            assert status == 200, (status, data)
        else:
            control("reset" if operation == "reset" else "snapshots/saved:restore")
        if kind == "tampered":
            raw = bytearray(base64.b64decode(token))
            raw[-1] ^= 1
            token = base64.b64encode(raw).decode()
        target = listen_target()
        target["addTarget"]["resumeToken"] = token
        resumed = Subscription(host, target)
        rows = resumed.until(
            lambda events: resume_finished(events) or any(target_change(e) == ("REMOVE", [2]) for e in events))
        if kind == "tampered" and profile == "strict":
            assert event_sequence(rows) == [("REMOVE", [2])], rows
            cause = rows[0]["targetChange"]["cause"]
            assert cause["code"] == 3 and cause["message"] == "bad resume token", rows
            return
        expected = ["documentChange"] if operation == "restore" else []
        assert event_sequence(rows) == [("ADD", [2]), ("RESET", [2]), *expected,
                                        ("CURRENT", [2]), ("NO_CHANGE", [])], rows
        if expected:
            assert documents(rows, "documentChange") == documents(saved, "documentChange"), rows
        after = rows[-1]["targetChange"]["readTime"]
        assert instant(after) > instant(before["readTime"]), (before["readTime"], after)
        set_value(host, 4)
        update = resumed.until(lambda events: any(boundary(e) for e in events))
        change, = documents(update, "documentChange")
        assert value(change["document"]) == "4", update
        assert instant(change["document"]["updateTime"]) >= instant(after), update

        # 書き込みがない区間でも、読み取りだけで進んだ時刻を次の置換に引き継ぐ。
        previous = update[-1]["targetChange"]["readTime"]
        for _ in range(2):
            control("reset")
            current = Subscription(host, listen_target()).until(resume_finished)[-1]["targetChange"]["readTime"]
            assert instant(current) > instant(previous), (previous, current)
            previous = current


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    table = Path(__file__).resolve().parents[2] / "verification/pict/fs-webchannel-replace.tsv"
    with table.open() as stream:
        for case in csv.DictReader(stream, delimiter="\t"):
            print(case, flush=True)
            exercise(Path(sys.argv[1]).resolve(), case["Profile"], case["Operation"], case["Token"], case["Target"])
