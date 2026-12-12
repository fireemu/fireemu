"""Compare GCS optional header presence on ordinary metadata updates and subsequent reads."""

import json
import random

from storage_gcs_cancel_id import request
from storage_metadata_blank import GCS, JSON, compare
from storage_metadata_type_size import write


def exercise(host, index, case):
    name = f"optional-{index}"
    path = f"{GCS}/{name}"
    if case["Prior"] == "empty":
        code, _, data = write(host, name, "gcsMultipart", {"contentDisposition": ""}, None)
        payload = b"after"
    else:
        payload = b"original"
        code, _, data = request(host, "POST", f"/upload{GCS}?uploadType=media&name={name}", payload)
    assert code == 200, (case, data)
    original = json.loads(data)
    fields = {"contentDisposition": "Disposition", "cacheControl": "Cache"}
    initial = {"absent": None, "empty": "", "text": "old"}[case["Prior"]]
    if initial == "":
        assert original["contentDisposition"] == "", (case, original)
        seed = {"cacheControl": ""}
    else:
        seed = dict.fromkeys(fields, initial)
    code, _, data = request(host, "PATCH", path, json.dumps(seed).encode(), JSON)
    assert code == 200, (case, data)
    before = json.loads(data)

    generator = random.Random(index)
    values = {"null": None, "empty": "", "text": "new-" + str(generator.getrandbits(64)), "boolean": False}
    document = {key: values[case[axis]] for key, axis in fields.items() if case[axis] != "omitted"}
    code, _, data = request(host, case["Method"], path, json.dumps(document).encode(), JSON)
    assert code == 200, (case, data)
    updated = json.loads(data)
    status, _, body = request(host, "GET", path)
    assert status == 200, (case, body)
    after = json.loads(body)
    assert updated["generation"] == after["generation"] == original["generation"]
    assert int(updated["metageneration"]) == int(after["metageneration"]) == int(before["metageneration"]) + 1
    assert request(host, "GET", path + "?alt=media")[2] == payload
    return tuple({key: obj[key] for key in fields if key in obj} for obj in (updated, after))


if __name__ == "__main__":
    compare("storage-metadata-put", exercise)
