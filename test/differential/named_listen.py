"""Compare named project replacements on existing Listen streams."""
import base64
import csv
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

from firestore_grpc_kindless_list import lf, one, vf
from firestore_listen_filter import END, Grpc, listen
from firestore_webchannel_document import DATABASE, Subscription, boundary, daemon, request, target_change

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/named-listen.tsv"
PROJECT = "demo-named"
NAMED = f"projects/{PROJECT}/databases/(default)"


def exchange(writer, message):
    writer.process.stdin.write(base64.b64encode(message) + b"\n")
    writer.process.stdin.flush()
    response = writer.process.stdout.readline()
    assert response, "Write closed before acknowledgement"
    return base64.b64decode(response.strip(), validate=True)


def run(binary, reference, row):
    with daemon(str(Path(binary).resolve()), "emulator", reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        control = urlsplit(ready["controlUrl"]).netloc

        def command(path, body=None, method="POST"):
            status, _, data = request(control, method, "/v1/sessions" + path, json.dumps(body or {}), ready["controlToken"])
            assert status == 200, (path, status, data)

        def write(value):
            body = {"fields": {"n": {"integerValue": str(value)}}}
            status, _, data = request(host, "PATCH", "/v1/" + doc, json.dumps(body))
            assert status == 200, (status, data)

        command("", {"name": "owned", "project": PROJECT})
        database = NAMED if row["Project"] == "owned" else DATABASE
        doc = database + "/documents/items/a"
        action = row["Action"]
        if action in ("restore", "unchanged"):
            write(1)
            command("/owned/snapshots", {"name": "saved"})
        if action != "unchanged":
            write(2)
        with listen(host, row["Transport"]) as stream, listen(host, "grpc", "Write") as writer:
            handshake = exchange(writer, lf(1, database))
            token = one(handshake, 2)
            assert one(handshake, 1) and token
            if isinstance(stream, Grpc):
                target = lf(1, database) + lf(2, lf(3, lf(2, doc)) + vf(5, 2))
                stream.process.stdin.write(base64.b64encode(target) + b"\n")
                stream.process.stdin.flush()
            else:
                target = {"database": database, "addTarget": {"targetId": 2, "documents": {"documents": [doc]}}}
                stream.channel = Subscription(host, target, database)

            def snapshot():
                if isinstance(stream, Grpc):
                    return stream.snapshot(None)
                events = []
                for event in stream.channel.until(lambda batch: any(map(boundary, batch))):
                    if "documentDelete" in event:
                        item = event["documentDelete"]
                        events.append(("delete", item["document"], item["removedTargetIds"]))
                    elif "documentChange" in event:
                        item = event["documentChange"]
                        document = item["document"]
                        events.append(("change", document["name"], document["fields"], item["targetIds"], []))
                    else:
                        events.append(target_change(event))
                return events

            observed = [snapshot()]
            if action == "delete":
                command("/owned", method="DELETE")
            elif action in ("restore", "unchanged"):
                command("/owned/snapshots/saved:restore")
            else:
                command("/owned/reset")
            if database == NAMED:
                observed.append(snapshot())
            document = lf(1, doc) + lf(2, lf(1, "n") + lf(2, vf(2, 3)))
            ack = exchange(writer, lf(3, lf(1, document)) + lf(4, token))
            assert one(ack, 2) and one(ack, 3), ack
            observed.append(snapshot())
            write(4)
            observed.append(snapshot())
            return observed


if __name__ == "__main__":
    with TABLE.open() as source:
        for row in csv.DictReader(source, delimiter="\t"):
            print(row, flush=True)
            expected = run(sys.argv[2], True, row)
            if row["Project"] == "owned":
                assert expected[1][0] == ("RESET", [2]) and expected[1][-2:] == [("CURRENT", [2]), END], expected
            assert run(sys.argv[1], False, row) == expected, row
