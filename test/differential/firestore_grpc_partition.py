"""Check the validation order of Firestore PartitionQuery through public gRPC."""

import argparse
import csv
from pathlib import Path
import random
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import unquote

from firestore_create_collection_id import RESOURCE, server
from firestore_grpc_kindless_list import lf, vf


TABLES = Path(__file__).resolve().parents[2] / "verification/pict"


def query(scope="group", predicate="none", order="implicit", cursor="none", option="normal", name="n"):
    selector = lf(2, lf(2, "items") + vf(3, 1))
    body = {"group": selector, "multiple": selector * 2, "collection": lf(2, lf(2, "items")),
            "omitted": b"", "kindless": lf(2, vf(3, 1))}[scope]
    if predicate == "field":
        body += lf(3, lf(2, lf(1, lf(2, name)) + vf(2, 5) + lf(3, vf(2, 1))))
    elif predicate != "none":
        operator = {"invalid": 1, "notNull": 5}.get(predicate, 3)
        operand = b"" if predicate == "missing" else lf(2, lf(2, name))
        body += lf(3, lf(3, vf(1, operator) + operand))
    if order != "implicit":
        direction = {"zero": 0, "desc": 2, "bad": 3, "negative": -1}.get(order, 1)
        path = name if order == "field" else "__name__"
        field = b"" if order == "missing" else lf(1, lf(2, path))
        body += lf(4, field + vf(2, direction))
        if order in ("keyThenField", "duplicate"):
            body += lf(4, lf(1, lf(2, name if order == "keyThenField" else path)))
    if cursor == "endTwo":
        body += lf(8, lf(1, vf(2, 1)) * 2)
    elif cursor != "none":
        value = lf(5, RESOURCE + "/items/a") if cursor == "startReference" else vf(2, 1)
        body += lf(7, lf(1, value))
    parent = RESOURCE + ("/a/b" if option == "ancestor" else "")
    request = lf(1, parent) + lf(2, body) + vf(3, 0 if option == "zeroCount" else 2)
    if option == "badToken":
        request += lf(4, "bad")
    if option == "negativeSize":
        request += vf(5, -1)
    return request


def boundary_cases():
    def order(field, *directions):
        return lf(4, lf(1, lf(2, field)) + b"".join(vf(2, value) for value in directions))

    def unary(field):
        return lf(3, vf(1, 3) + lf(2, lf(2, field)))

    def composite(*filters):
        return lf(3, lf(1, vf(1, 1) + b"".join(lf(2, item) for item in filters)))

    def equal(field):
        return lf(2, lf(1, lf(2, field)) + vf(2, 5) + lf(3, vf(2, 1)))

    group = lf(2, lf(2, "items") + vf(3, 1))
    for value in (-(1 << 31), (1 << 31) - 1):
        yield str(value), group + order("__name__", value)
    yield "last direction", group + order("__name__", 3, 0)
    yield "bad last direction", group + order("__name__", 1, 3)
    yield "direct kindless", lf(2, b"")
    yield "two duplicate fields", group + order("x") + order("a") + order("x") + order("a")
    yield "different long paths", group + order("f." * 32 + "x") + order("f." * 32 + "y")
    yield "same quoted field", group + order("a") + order("`" + "a" + "`")
    yield "empty field", group + order("")
    yield "implicit direction", group + order("__name__")
    yield "sorted non-key fields", composite(unary("z"), unary("a"))
    yield "empty composite", composite()
    yield "long field", lf(3, unary("f" * 1025))
    yield "ordered non-key fields", composite(unary("a"), unary("z"))
    yield "kind before path", composite(unary("a"), equal("z"))
    yield "field before unary", composite(equal("z"), unary("a"))
    yield "duplicate followed by keys", group + order("b") + order("b") + order("a") + order("a")
    yield "interleaved field order", group + order("z") + order("b") + order("d") + order("b")
    yield "unquoted duplicate", group + order("items") + order("items")
    yield "bad field", group + order("a..b")
    yield "missing fields before direction", group + order("", 3)
    yield "direct named selector", lf(2, lf(2, "items"))
    yield "kindless property order", order("n")
    yield "kindless key ascending", order("__name__")
    yield "kindless key descending", order("__name__", 2)
    yield "kindless later property", order("__name__") + order("n")
    yield "zero non-key clauses", composite(unary("__name__"))
    yield "ambiguous invalid direction", group + order("n", 3) + order("__name__")
    yield "multi-selector bad order", group + group + order("__name__", -1)
    yield "quoted key without group", order("`__name__`")
    yield "quoted key unary", group + composite(unary("`__name__`"))
    yield "key unary over kindless field", composite(unary("a"), unary("__name__"))
    yield "key unary on collection", group + composite(unary("__name__"))
    yield "direction and field in same clause", group + order("a..b", -1)
    yield "invalid field following a valid clause", group + order("a") + order("a..b") + order("q", 3)
    yield "quoted name key", group + order("`__name__`")
    yield "field after invalid first clause", group + order("a..b") + order("__name__", -1)


def requests(host, inputs, folder):
    # Keep each CLI's connection open. Fail on the first transfer error even if a later call would succeed.
    cmd = ["curl", "-q", "--fail-early"]
    for i, payload in enumerate(inputs):
        if i:
            cmd.append("--next")
        (folder / f"request{i}").write_bytes(struct.pack(">BI", 0, len(payload)) + payload)
        cmd.extend(["-sS", "--max-time", "10", "--http2-prior-knowledge", "--noproxy", "*",
                    "-H", "te: trailers", "-H", "authorization: Bearer owner", "-H", "content-type: application/grpc",
                    "-D", f"headers{i}", "-o", f"body{i}", "--data-binary", f"@request{i}",
                    f"http://{host}/google.firestore.v1.Firestore/PartitionQuery"])
    subprocess.run(cmd, cwd=folder, check=True)
    results = []
    for i in range(len(inputs)):
        metadata = (folder / f"headers{i}").read_text()
        codes = re.findall(r"^grpc-status:[ \t]*(\d+)[ \t]*$", metadata, re.I | re.M)
        messages = re.findall(r"^grpc-message:[ \t]*(.*)$", metadata, re.I | re.M)
        assert len(codes) == 1 and len(messages) <= 1, metadata
        frame = (folder / f"body{i}").read_bytes()
        status = int(codes[0])
        if status == 0:
            assert len(frame) >= 5 and struct.unpack_from(">BI", frame) == (0, len(frame) - 5), frame
        else:
            assert not frame, frame
        results.append((status, unquote(messages[0]) if messages else "", frame))
    return results


def observe(binary, profile, reference, inputs):
    with TemporaryDirectory() as folder, server(binary, profile, reference) as host:
        return requests(host, inputs, Path(folder))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    table = "firestore-grpc-partition" + (".seed" if args.required_cases else "") + ".tsv"
    with (TABLES / table).open() as stream:
        next(stream)
        rows = list(csv.reader(stream, delimiter="\t"))
    rng = random.Random(793)
    total = mismatches = 0
    for profile in ("strict", "emulator"):
        cases = [case for p, *case in rows if p == profile]
        if not args.required_cases:
            for _ in range(24):
                cases.append(["group", rng.choice(["none", "isNull", "notNull", "field"]),
                              rng.choice(["implicit", "key", "field", "keyThenField"]),
                              rng.choice(["none", "startNumber", "endTwo"]), rng.choice(["normal", "badToken"]),
                              "nested.n" + str(rng.randrange(10000))])
        inputs = [query(*case) for case in cases]
        for label, body in boundary_cases():
            cases.append([label])
            inputs.append(lf(1, RESOURCE) + lf(2, body) + vf(3, 2))
        expected = observe(args.reference.resolve(), profile, True, inputs)
        actual = observe(args.native.resolve(), profile, False, inputs)
        first, token = (expected[inputs.index(query(predicate="isNull", option=opt))] for opt in ("normal", "badToken"))
        if profile == "strict":
            assert first[0] == 9 and first == token, (first, token)
            assert "COLLECTION_GROUP_ASC index for collection items and field n." in first[1]
            assert "?create_exemption=" in first[1]
        else:
            assert first[0] == 0 and token[0] == 3, (first, token)
        assert expected[inputs.index(query(order="key"))] == (0, "", bytes(5))
        total += len(cases)
        for case, want, got in zip(cases, expected, actual):
            if want != got:
                print("mismatch", profile, case, want, got)
                mismatches += 1
    assert not mismatches, f"{mismatches} of {total} gRPC partition queries differ"
    print(f"{total} gRPC PartitionQuery responses match, including {len(rows)} required or generated cases")


if __name__ == "__main__":
    main()
