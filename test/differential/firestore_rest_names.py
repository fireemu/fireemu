"""Compare document-name diagnostics and failed writes through the public Firestore REST port."""
import argparse
import csv
from pathlib import Path
import random
from urllib.parse import quote

from firestore_create_collection_id import DOCS, RESOURCE, request, server


NAMES = {
    "Collection": "err", "Parent": None, "Dot": "err/.", "DotDot": "err/..", "Reserved": "err/__x__",
    "ReservedCollection": "__err__/x", "Long": "err/" + "i" * 1501, "Limit": "err/" + "i" * 1500,
    "Nested": "c/é/sub/__id__", "Control": "c/é\x80", "Empty": "c//__r__/y",
    "OddReserved": "__r__/x/k", "CollectionDot": "é/doc/./x", "LongCollection": "k" * 1501 + "/d",
    "Normal": "ordinary/item",
}


def operation(host, method, relative):
    name = RESOURCE + "/" + relative if relative is not None else "not/a/valid/name/at/all/x"
    if method == "BatchGet":
        return request(host, "POST", DOCS + ":batchGet", {"documents": [name]})
    if method in ("Commit", "BatchWrite"):
        rpc = ":commit" if method == "Commit" else ":batchWrite"
        return request(host, "POST", DOCS + rpc, {"writes": [
            {"update": {"name": name, "fields": {"a": {"integerValue": "1"}}}}]})
    return request(host, method.upper(), "/v1/" + quote(name, safe="/()"), {"fields": {}} if method == "Patch" else None)


def observe(binary, profile, reference, rows, roots):
    observations = {}
    with server(binary, profile, reference) as host:
        for row in rows:
            if row["Profile"] != profile:
                continue
            method, key = row["Operation"], row["Name"]
            response = operation(host, method, NAMES[key])
            observations[method, key] = response
            assert response[0] == (200 if key in ("Normal", "Limit") else 400), (row, response)
        for method in ("Get", "Patch", "Delete"):
            for key in ("LongCollection", "ReservedCollection", "Nested"):
                observations[method, key] = operation(host, method, NAMES[key])
        for method in ("Commit", "BatchGet"):
            for rel in ("", "c/\x01/__r__/y", "\x00/x", "c\x7f/x", "./x" + ("/c/" + "d" * 1400) * 6,
                        "./x" + ("/c/" + "d" * 1400) * 6 + "/c", "c/d/" * 100 + "c/d"):
                observations[method, rel[:20], len(rel)] = operation(host, method, rel)
            for n in (8191, 8192, 8193):
                relative = "é" + "x" * (n - len(RESOURCE) - 3)
                observations[method, "echo", n] = operation(host, method, relative)
        database = RESOURCE.removesuffix("/documents")
        for name in ("", "projects", "projects/", "projects/p", database, database + "/", database + "/d",
                     RESOURCE[:-1], RESOURCE, RESOURCE + "x",
                     RESOURCE.replace("/documents", "/invalid/documents") + "/a/b",
                     RESOURCE.replace("/documents", "/invalid/documents") + "/a"):
            observations["BatchGet", "parent", name] = request(host, "POST", DOCS + ":batchGet", {"documents": [name]})
        observations["BatchGet", "collection-limit"] = operation(host, "BatchGet", "c" * 1500 + "/..")
        for row in roots:
            if row["Profile"] != profile:
                continue
            method = row["Method"]
            path = DOCS + ("/" if row["Root"] == "Slash" else "")
            body = {} if method in ("PATCH", "POST", "PUT") else None
            result = request(host, method, path, body)
            observations[method, row["Root"]] = result
            if reference:
                if method in ("POST", "PUT"):
                    assert result == (404, "Not Found\n"), result
                else:
                    assert result == (400, {"error": {"code": 400, "status": "INVALID_ARGUMENT",
                                                      "message": f"invalid parent: {RESOURCE} is not a document name"}}), result
        # Normal collection, document and custom routes still operate after the root refusals.
        path = DOCS + "/rootCheck"
        observations["create"] = request(host, "POST", path + "?documentId=item", {"fields": {}})
        observations["list"] = request(host, "GET", path)
        observations["get"] = request(host, "GET", path + "/item")
        observations["patch"] = request(host, "PATCH", path + "/item", {"fields": {"x": {"integerValue": "2"}}})
        observations["readback"] = request(host, "POST", DOCS + ":batchGet", {"documents": [RESOURCE + "/rootCheck/item"]})
        observations["delete"] = request(host, "DELETE", path + "/item")
        observations["deleted"] = request(host, "GET", path + "/item")
        assert all(observations[key][0] == 200 for key in ("create", "list", "get", "patch", "readback", "delete"))
        assert observations["deleted"][0] == 404
        rng = random.Random(154)
        for i in range(16):
            rel = "x/é/" * rng.randrange(6) + "items/" + rng.choice([".", "..", "__reserved__", "ø" * 751])
            observations["random", i] = operation(host, rng.choice(["Commit", "BatchGet", "BatchWrite"]), rel)
        for method in ("Commit", "BatchWrite"):
            rpc = ":commit" if method == "Commit" else ":batchWrite"
            writes = [{"update": {"name": RESOURCE + "/survivors/" + name}} for name in ("first", "..", "last")]
            observations[method, "rejected"] = request(host, "POST", DOCS + rpc, {"writes": writes})
            for suffix in ("first", "last"):
                result = request(host, "GET", DOCS + "/survivors/" + suffix)
                assert result[0] == 404
                observations[method, suffix] = result
    return observations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    model = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-name.tsv"
    with model.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with model.with_name("firestore-rest-root.tsv").open(newline="") as stream:
        roots = list(csv.DictReader(stream, delimiter="\t"))
    failed = 0
    for profile in ("emulator", "strict"):
        expected = observe(args.reference.resolve(), profile, True, rows, roots)
        actual = observe(args.native.resolve(), profile, False, rows, roots)
        diff = [key for key in expected if actual[key] != expected[key]]
        print(f"{profile}: {len(expected)} observations with {len(diff)} differences")
        for key in diff:
            print(key, repr(expected[key])[:195], repr(actual[key])[:145])
        failed += len(diff)
    assert not failed, failed


if __name__ == "__main__":
    main()
