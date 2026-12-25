"""Compare Firebase folder visibility and exact continuation tokens after GCS uploads."""

import json
from urllib.parse import quote, urlencode

from storage_gcs_cancel_id import request
from storage_metadata_blank import FIREBASE, GCS, compare


def exercise(host, index, case):
    prefix = f"case{index}/"
    names = {"marker": ["dir/"], "double": ["dir//inner"], "child": ["dir/child"],
             "duplicate": ["dir/", "dir/child"], "regular": ["dir"], "nested": ["dir-leaf/"],
             "self": [""]}[case["Name"]]
    for suffix in names + ["z.txt"]:
        path = f"/upload{GCS}?uploadType=media&name={quote(prefix + suffix, safe='')}"
        status, _, data = request(host, "POST", path, b"content")
        assert status == 200, (case, data)

    params = {"prefix": prefix, "maxResults": 1 if case["Page"] == "one" else 1000}
    if case["Delimiter"] != "none":
        params["delimiter"] = "/" if case["Delimiter"] == "slash" else "-"
    pages = []
    for _ in range(len(names) + 1):
        status, _, data = request(host, "GET", FIREBASE + "?" + urlencode(params))
        assert status == 200, (case, data)
        page = json.loads(data)
        pages.append(page)
        if "nextPageToken" not in page:
            return pages
        params["pageToken"] = page["nextPageToken"]
    raise AssertionError(("listing did not terminate", case, pages))


if __name__ == "__main__":
    compare("storage-entry", exercise)
