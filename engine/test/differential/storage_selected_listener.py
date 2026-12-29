"""Check Storage listener selection before dispatching uploads or cancellations on the shared port."""

import csv
import json
from pathlib import Path
import sys

from storage_declared_bucket import MAPPING, PROJECT, TARGETS, run
from storage_gcs_cancel_id import request


def exercise(host, operation):
    upload = "/upload/storage/v1/b/primary.bucket/o"
    media = upload + "?uploadType=media&name=media"
    valid = b"{}" + b" " * 70
    method, path, body = {
        "firebaseWrite": ("POST", "/v0/b/primary.bucket/o?name=firebase", valid),
        "mediaWrite": ("POST", media, valid),
        "malformedWrite": ("POST", media, b"x" * 72),
        "missingDelete": ("DELETE", upload, None),
        "unknownDelete": ("DELETE", upload + "?upload_id=unknown", None),
    }[operation]
    status, _, result = request(host, method, path, body)
    if status == 200:
        meta = json.loads(result)
        return status, meta["bucket"], meta["name"], meta["size"]
    if operation == "malformedWrite":
        error = json.loads(result)["error"]
        return status, error["code"], error["status"]
    return status, result


def shared_versions(dedicated, shared):
    bucket = "/storage/v1/b/primary.bucket"
    firebase = "/v0/b/primary.bucket/o"
    headers = {"Content-Type": "application/json"}
    assert request(shared, "PATCH", bucket, b'{"versioning":{"enabled":true}}', headers)[0] == 200
    for url in (bucket, f"/storage/v1/b?project={PROJECT}"):
        code, _, body = request(shared, "GET", url)
        assert code == 200 and json.loads(body).keys() == json.loads(request(dedicated, "GET", url)[2]).keys(), body
    for mode in ("media", "multipart", "firebase"):
        name = f"shared-{mode}"
        path = f"{bucket}/o/{name}"
        upload = f"/upload{bucket}/o?uploadType=media&name={name}"
        old = json.loads(request(dedicated, "POST", upload, b"before")[2])["generation"]
        data, extra = b"after", {}
        if mode == "multipart":
            upload = upload.replace("=media", "=multipart")
            extra = {"Content-Type": "multipart/related; boundary=part"}
            data = (b'--part\r\nContent-Type: application/json\r\n\r\n' + json.dumps({"name": name}).encode()
                    + b'\r\n--part\r\nContent-Type: text/plain\r\n\r\nafter\r\n--part--\r\n')
        elif mode == "firebase":
            upload = f"{firebase}?name={name}"
        code, _, body = request(shared, "POST", upload, data, extra)
        assert code == 200, (mode, body)
        live = json.loads(body)["generation"]
        assert old != live
        for deleted in (False, True):
            if deleted:
                target = f"{firebase}/{name}" if mode == "firebase" else path
                assert request(shared, "DELETE", target)[0] == 204
            assert request(shared, "GET", path)[0] == (404 if deleted else 200)
            for gen, expected in ((old, b"before"), (live, b"after")):
                assert request(shared, "GET", f"{path}?generation={gen}&alt=media")[2] == expected, (mode, gen)
            listing = f"{bucket}/o?versions=true&prefix={name}"
            items = json.loads(request(shared, "GET", listing)[2])["items"]
            reference = json.loads(request(dedicated, "GET", listing)[2])["items"]
            assert sorted(i["generation"] for i in items) == sorted([old, live])
            assert [(i["generation"], i.keys()) for i in items] == [(i["generation"], i.keys()) for i in reference]


def generations(dedicated, shared):
    bucket = "/storage/v1/b/primary.bucket"
    headers = {"Content-Type": "application/json"}
    assert request(dedicated, "PATCH", bucket, b'{"versioning":{"enabled":true}}', headers)[0] == 200
    for port, host in enumerate((dedicated, shared)):
        for method in ("DELETE", "GET", "PATCH"):
            for target in ("old", "live", "absent", "invalid"):
                name = f"version-{port}-{method}-{target}"
                path = f"{bucket}/o/{name}"
                upload = f"/upload{bucket}/o?uploadType=media&name={name}"
                payloads = (b"a" * 72, b"b" * 73)
                old, live = [json.loads(request(dedicated, "POST", upload, data)[2])["generation"]
                             for data in payloads]
                assert old != live
                value = {"old": old, "live": live, "absent": "18446744073709551615", "invalid": "x"}[target]
                body = b'{"metadata":{"label":"changed"}}' if method == "PATCH" else None
                code, _, data = request(host, method, f"{path}?generation={value}", body, headers)
                expected = {"absent": 404, "invalid": 400}.get(target, 204 if method == "DELETE" else 200)
                assert code == expected, (name, code, data)
                if code == 200:
                    assert json.loads(data)["generation"] == value, (name, data)
                if method == "GET":
                    download = f"/download{path}?generation={value}&alt=media"
                    status, _, media = request(host, "GET", download)
                    assert status == expected, (download, status, media)
                    if status == 200:
                        assert media == (payloads[0] if target == "old" else payloads[1]), download
                for gen, payload in zip((old, live), payloads):
                    selected = f"{path}?generation={gen}"
                    status, _, meta = request(dedicated, "GET", selected)
                    if method == "DELETE" and gen == value:
                        assert status == 404, name
                        continue
                    assert status == 200, name
                    changed = json.loads(meta).get("metadata", {}).get("label") == "changed"
                    assert changed == (method == "PATCH" and gen == value), name
                    assert request(host, "GET", selected + "&alt=media")[2] == payload, name
                current = request(dedicated, "GET", path)
                if method == "DELETE" and value == live:
                    assert current[0] == 404
                else:
                    assert json.loads(current[2])["generation"] == live, name
                if method == "GET" and target == "old":
                    for action in ("copyTo", "rewriteTo"):
                        dest = f"{bucket}/o/{name}-{action}"
                        url = f"{path}/{action}/b/primary.bucket/o/{name}-{action}?sourceGeneration={old}"
                        assert request(host, "POST", url, b"{}", headers)[0] == 200, url
                        assert request(dedicated, "GET", dest + "?alt=media")[2] == payloads[0]


def observe(binary, reference, cases):
    results = {}
    for profile, selection, spill in sorted({(r["Profile"], r["Selection"], r["Spill"]) for r in cases}):
        group = [r for r in cases if (r["Profile"], r["Selection"], r["Spill"]) == (profile, selection, spill)]

        def probe(desc, dedicated):
            env = desc["environment"]
            assert "FIREBASE_AUTH_EMULATOR_HOST" not in env
            assert ("FIRESTORE_EMULATOR_HOST" in env) == (selection == "firestore")
            listener = dedicated if selection == "storage" else env["FIRESTORE_EMULATOR_HOST"]
            return [exercise(listener, r["Operation"]) for r in group]

        results[profile, selection, spill] = run(binary, reference, profile, "targets", TARGETS, MAPPING,
                                                  probe, only=selection, spill=spill == "on")
        if selection == "storage" and not reference:
            def shared(desc, dedicated):
                listener = desc["environment"]["FIRESTORE_EMULATOR_HOST"]
                assert listener != dedicated
                shared_versions(dedicated, listener)
                if profile == "strict":
                    generations(dedicated, listener)
                return [exercise(listener, r["Operation"]) for r in group]

            extra = run(binary, False, profile, "targets", TARGETS, MAPPING, shared,
                        only="storage,firestore", spill=spill == "on")
            assert extra == results[profile, selection, spill]
    return results


def main():
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage-selected-listener.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    actual = observe(Path(sys.argv[1]).resolve(), False, cases)
    if len(sys.argv) > 2:
        expected = observe(Path(sys.argv[2]).resolve(), True, cases)
        differences = [(key, expected[key], value) for key, value in actual.items() if expected[key] != value]
        assert not differences, differences
    for (profile, selection, spill), results in actual.items():
        group = [r for r in cases if (r["Profile"], r["Selection"], r["Spill"]) == (profile, selection, spill)]
        for case, result in zip(group, results):
            operation = case["Operation"]
            if selection == "firestore":
                wanted = (400, 400, "INVALID_ARGUMENT") if operation == "malformedWrite" else (404, b"Not Found\n")
            elif operation == "missingDelete":
                wanted = 400, b"Bad Request"
            elif operation == "unknownDelete":
                wanted = 404, b"Not Found"
            else:
                wanted = 200, "primary.bucket", "firebase" if operation == "firebaseWrite" else "media", "72"
            assert result == wanted, (case, result)
    print(f"{len(cases)} Storage listener selections passed")


if __name__ == "__main__":
    main()
