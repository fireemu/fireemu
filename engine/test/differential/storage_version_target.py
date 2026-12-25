"""Compare mutations and readback of live and archived Storage generations."""

import json

from storage_gcs_cancel_id import request
from storage_metadata_blank import BUCKET, FIREBASE, GCS, JSON, compare


def exercise(host, index, case):
    bucket = GCS.removesuffix("/o")
    assert request(host, "PATCH", bucket, b'{"versioning":{"enabled":true}}', JSON)[0] == 200
    name = f"generation-{index}"
    target = f"{GCS}/{name}"

    def upload(payload):
        status, _, data = request(host, "POST", f"/upload{GCS}?uploadType=media&name={name}", payload)
        assert status == 200, data
        return json.loads(data)["generation"]

    def summary(response):
        status, _, body = response
        if status != 200:
            return status
        item = json.loads(body)
        return status, item["metageneration"], item.get("metadata", {}).get("label"), "timeDeleted" in item

    old = upload(b"first")
    if case["History"] == "overwrite":
        upload(b"second")
    else:
        endpoint = FIREBASE if case["History"] == "firebase" else GCS
        assert request(host, "DELETE", f"{endpoint}/{name}")[0] == 204
    selector = {"old": f"?generation={old}", "live": "", "absent": "?generation=9223372036854775807"}[case["Target"]]
    result = request(host, case["Method"], target + selector, b'{"metadata":{"label":"new"}}', JSON)
    saved = target + f"?generation={old}"
    previous = summary(request(host, "GET", saved))
    current = summary(request(host, "GET", target))
    code, _, media = request(host, "GET", saved + "&alt=media")
    restored = request(host, "POST", f"{target}/copyTo/b/{BUCKET}/o/{name}-restored?sourceGeneration={old}", b"{}", JSON)
    return summary(result), previous, current, code, media if code == 200 else None, summary(restored)


if __name__ == "__main__":
    compare("storage-version-target", exercise)
