"""Compare Firestore REST transaction diagnostics and follow-up state against Rust."""

import argparse
import csv
from pathlib import Path

from firestore_create_collection_id import DOCS, RESOURCE, STAMP, request, server


def exercise(binary, profile, reference, rows):
    observations = {}
    with server(binary, profile, reference) as host:
        def transaction(body=None):
            status, result = request(host, "POST", DOCS + ":beginTransaction", body or {})
            assert status == 200, result
            return result["transaction"]

        def record(label, route, body):
            status, result = request(host, "POST", DOCS + ":" + route, body)
            if status == 200 and route == "commit":
                result = [len(result.get("writeResults", []))]
            if status == 200 and route == "batchGet":
                result = [{k: v for k, v in row.items() if k != "readTime"} for row in result]
            observations[label] = (status, result)
            return status

        def write(name):
            return {"update": {"name": RESOURCE + "/tx/" + name, "fields": {"v": {"integerValue": "1"}}}}

        def commit(label, token, writes):
            return record(label, "commit", {"transaction": token, "writes": writes})

        def absent(name):
            status, _ = request(host, "GET", DOCS + "/tx/" + name)
            observations["absent", name] = status

        done = transaction()
        assert commit("initial commit", done, [write("first")]) == 200
        commit("commit-finished-transaction-again", done, [write("finished")])
        record("rollback finished token", "rollback", {"transaction": done})
        absent("finished")

        rolled = transaction()
        assert record("initial rollback", "rollback", {"transaction": rolled}) == 200
        commit("commit-after-rollback", rolled, [write("rolled")])
        record("repeat rollback", "rollback", {"transaction": rolled})
        absent("rolled")

        readonly = transaction({"options": {"readOnly": {}}})
        commit("read-only-commit-with-writes", readonly, [write("readOnly")])
        commit("empty commit after read-only refusal", readonly, [])
        absent("readOnly")

        status, result = request(host, "POST", DOCS + ":batchGet",
                                 {"documents": [RESOURCE + "/tx/first"], "newTransaction": {}})
        assert status == 200 and result[1]["found"]["name"] == RESOURCE + "/tx/first", result
        new = result[0]["transaction"]
        commit("commit-the-new-transaction", new, [write("new")])
        record("rollback after read-only refusal", "rollback", {"transaction": new})
        absent("new")

        commit("commit-with-malformed-transaction", "not base64!", [write("malformed")])
        commit("quoted malformed bytes", 'bad"\né', [write("malformed")])
        commit("wrong token type", 3, [])
        commit("malformed token before operation checks", "%", [{}])
        commit("writes type before token decoding", "%", False)
        commit("null writes before token decoding", "%", None)
        commit("empty token is omitted", "", [])
        absent("malformed")

        batched = transaction()
        record("batch-with-transaction-is-refused", "batchWrite", {"transaction": batched, "writes": [write("batched")]})
        record("transaction key before writes shape", "batchWrite", {"transaction": None, "writes": False})
        record("transaction sorts before other unknown key", "batchWrite", {"zzz": 1, "transaction": batched})
        record("another unknown key sorts first", "batchWrite", {"transaction": batched, "aaa": 1})
        record("unknown key before selector conflict", "batchGet",
               {"transaction": batched, "readTime": STAMP, "extra": True})
        absent("batched")
        commit("batch refusal preserves token", batched, [write("afterBatch")])

        for i, row in enumerate(rows):
            if row["Profile"] != profile:
                continue
            token = transaction()
            documents = {"valid": [RESOURCE + "/tx/first"], "non-array": "",
                         "non-string": [RESOURCE + "/tx/first", 3], "null": None, "bad-path": ["bad"]}
            body = {"documents": documents[row["Documents"]]}
            selectors = row["Selectors"]
            if selectors in ("transaction-readTime", "transaction-newTransaction", "all", "transaction-null"):
                body["transaction"] = token
            if selectors in ("transaction-readTime", "readTime-newTransaction", "all"):
                body["readTime"] = STAMP
            if selectors in ("transaction-newTransaction", "readTime-newTransaction", "all"):
                body["newTransaction"] = {}
            if selectors in ("transaction-null", "all-null"):
                body.update(readTime=None, newTransaction=None)
                if selectors == "all-null":
                    body["transaction"] = None
            if row["Mask"] == "bad":
                body["mask"] = False
            record(("batch-get selectors", i, tuple(row.values())), "batchGet", body)
            commit(("batch-get preserves token", i), token, [write(f"afterGet{i}")])
    return observations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-transaction-errors.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    failures = 0
    for profile in ("emulator", "strict"):
        expected = exercise(args.reference.resolve(), profile, True, rows)
        actual = exercise(args.native.resolve(), profile, False, rows)
        diffs = [(key, expected[key], actual[key]) for key in expected if expected[key] != actual[key]]
        print(f"{profile}: {len(expected)} observations, {len(diffs)} differences")
        for key, rust, native in diffs:
            print(f"  {key!r}\n    Rust {rust!r}\n    native {native!r}")
        failures += len(diffs)
    raise SystemExit(bool(failures))


if __name__ == "__main__":
    main()
