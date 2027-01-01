"""固定時計で状態を置換した後のWebChannel再接続を検査する。"""

import base64
import csv
import json
from itertools import product
import sys
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from firestore_listen_query import ROOT, query_target
from firestore_webchannel_document import (
    DATABASE, STAMP, Subscription, add_target, boundary, daemon, documents, event_sequence, request,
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
        after = rows[-1]["targetChange"]["readTime"]
        assert instant(after) > instant(before["readTime"]), (before["readTime"], after)
        if expected:
            # 復元時は watch/read の単調性を保つため updateTime のみ新バージョンへ更新される。
            got_docs = documents(rows, "documentChange")
            saved_docs = documents(saved, "documentChange")
            assert len(got_docs) == len(saved_docs), (got_docs, saved_docs)
            for got, orig in zip(got_docs, saved_docs):
                assert {k: v for k, v in got.items() if k != "document"} == {
                    k: v for k, v in orig.items() if k != "document"
                }, (got, orig)
                assert {k: v for k, v in got["document"].items() if k != "updateTime"} == {
                    k: v for k, v in orig["document"].items() if k != "updateTime"
                }, (got, orig)
                ut = instant(got["document"]["updateTime"])
                assert instant(before["readTime"]) < ut <= instant(after), (before["readTime"], got, after)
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


def rewind(binary, reset_first):
    with daemon(binary, "strict", False) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]

        def control(path, **body):
            status, _, data = request(urlsplit(ready["controlUrl"]).netloc, "POST",
                                      "/v1/sessions" + path, json.dumps(body), token=ready["controlToken"])
            assert status == 200, (status, data)

        def commit(database, revision="1"):
            # A no-op Set preserves updateTime. Force a change even when the clock is frozen.
            write = {"update": {"name": database + "/documents/items/a",
                                "fields": {"revision": {"integerValue": revision}}},
                     "updateTransforms": [{"fieldPath": "ts", "setToServerValue": "REQUEST_TIME"}]}
            status, _, data = request(host, "POST", "/v1/" + database + "/documents:commit",
                                      json.dumps({"writes": [write]}))
            assert status == 200, data
            result = json.loads(data)["writeResults"][0]
            # REQUEST_TIME has millisecond precision even as commit versions advance by microseconds.
            updated = instant(result["updateTime"])
            assert instant(result["transformResults"][0]["timestampValue"]) == updated.replace(
                microsecond=updated.microsecond // 1000 * 1000), result
            return updated

        named = "projects/demo-rewind/databases/(default)"
        control("", name="named", project="demo-rewind")
        control("/default/clock:freeze")
        control("/default/clock:advance", seconds=30 * 86400)
        for database in (DATABASE, named):
            assert commit(database) == instant(STAMP) + timedelta(days=30)
        control("/named/snapshots", name="future")
        if reset_first:
            control("/default/reset")
        control("/default/clock:set", instant=STAMP, allowBackwards=True)
        if not reset_first:
            control("/default/reset")
        control("/named/reset" if reset_first else "/named/snapshots/future:restore")
        for database in (DATABASE, named):
            assert commit(database) == instant(STAMP), database
            status, _, data = request(host, "POST", "/v1/" + database + "/documents:batchGet",
                                      json.dumps({"documents": [database + "/documents/items/a"]}))
            assert status == 200 and instant(json.loads(data)[0]["readTime"]) == instant(STAMP), data
            assert commit(database, "2") == instant(STAMP) + timedelta(microseconds=1), database


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    for reset_first in (True, False):
        rewind(Path(sys.argv[1]).resolve(), reset_first)
    table = Path(__file__).resolve().parents[2] / "verification/pict/fs-webchannel-replace.tsv"
    with table.open() as stream:
        cases = [(row["Profile"], row["Operation"], row["Token"], row["Target"])
                 for row in csv.DictReader(stream, delimiter="\t")]
    # Run the seeded cases first and retain the original exhaustive coverage.
    combinations = product(("strict", "emulator"), ("reset", "restore", "clear"),
                           ("valid", "tampered"), ("document", "query"))
    for case in dict.fromkeys([*cases, *combinations]):
        print(case, flush=True)
        exercise(Path(sys.argv[1]).resolve(), *case)
