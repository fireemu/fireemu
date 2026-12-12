"""Check the validation order of Firestore PartitionQuery through public gRPC."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from firestore_create_collection_id import RESOURCE, server
from firestore_grpc_kindless_list import lf, vf
from firestore_map_content import grpc


def query(scope="group", predicate="none", order="implicit", cursor="none", option="normal"):
    selector = lf(2, lf(2, "items") + vf(3, 1))
    body = selector
    if predicate == "isNull":
        body += lf(3, lf(3, vf(1, 3) + lf(2, lf(2, "n"))))
    if order == "key":
        body += lf(4, lf(1, lf(2, "__name__")) + vf(2, 1))
    request = lf(1, RESOURCE) + lf(2, body) + vf(3, 2)
    if option == "badToken":
        request += lf(4, "bad")
    return request


def observe(binary, profile, reference, inputs):
    with TemporaryDirectory() as folder, server(binary, profile, reference) as host:
        return [grpc(host, "PartitionQuery", request, Path(folder)) for request in inputs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    inputs = [query(predicate="isNull"), query(predicate="isNull", option="badToken"), query(order="key")]
    for profile in ("strict", "emulator"):
        expected = observe(args.reference.resolve(), profile, True, inputs)
        actual = observe(args.native.resolve(), profile, False, inputs)
        if profile == "strict":
            assert expected[0][0] == 9 and expected[0] == expected[1], expected
            assert "COLLECTION_GROUP_ASC index for collection items and field n." in expected[0][1]
            assert "?create_exemption=" in expected[0][1]
        else:
            assert expected[0][0] == 0, expected
        assert expected[2][0] == 0, expected
        assert actual == expected, (profile, actual, expected)


if __name__ == "__main__":
    main()
