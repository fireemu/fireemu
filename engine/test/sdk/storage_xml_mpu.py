# /// script
# requires-python = ">=3.10"
# dependencies = ["google-cloud-storage==2.19.0", "google-resumable-media==2.7.2"]
# ///
"""Exercise Cloud Storage XML uploads through the official Python client.

transfer_manager.py (2.19.0) forwards object metadata at initiation, collects
part ETags in order, and cancels on failure. google.resumable_media._upload
(2.7.2) reads the S3-namespaced UploadId, verifies X-Goog-Hash against the
local part MD5, includes the exact ETag in the completion XML and requires
HTTP 204 for cancellation. Keep the real transport and checksum defaults.
"""
from base64 import b64encode
from contextlib import closing
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote
import xml.etree.ElementTree as ET

import google_crc32c
from google.auth.credentials import AnonymousCredentials
from google.cloud.storage import Client, transfer_manager
from google.resumable_media.common import InvalidResponse
from google.resumable_media.requests.upload import XMLMPUContainer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "differential"))
from storage_max_object_bytes import BUCKET, PROJECT
from storage_metadata_blank import observe

PART = 5 * 1024 * 1024
TYPE = "application/x-xml-mpu-test"


def exercise(host, index, scenario):
    endpoint = "http://" + host
    bucket = f"{endpoint}/{BUCKET}"
    name = "sdk/" + scenario
    url = bucket + "/" + quote(name, safe="")
    with tempfile.TemporaryDirectory() as directory, closing(Client(
        project=PROJECT, credentials=AnonymousCredentials(), client_options={"api_endpoint": endpoint}
    )) as client:
        transport = client._http
        transport.trust_env = False
        events = []

        def record(response, **kwargs):
            request = response.request
            if request.url.endswith("?uploads") and request.method == "POST" and scenario != "cancel":
                assert request.headers["x-goog-meta-origin"] == "python-sdk"
            if scenario == "complete" and request.method == "POST" and "uploadId=" in request.url:
                expected = b64encode(google_crc32c.Checksum(payload).digest()).decode("ascii")
                assert response.headers.get("x-goog-hash") == "crc32c=" + expected
            events.append((request.method, response.status_code))

        transport.hooks["response"].append(record)
        path = Path(directory) / "source.bin"
        blob = client.bucket(BUCKET).blob(name)
        blob.metadata = {"origin": "python-sdk"}
        if scenario == "cancel":
            container = XMLMPUContainer(url, str(path))
            container.initiate(transport, TYPE)
            listing = transport.get(bucket + "?uploads", timeout=10)
            listing.raise_for_status()
            assert ET.fromstring(listing.content).findtext(".//{*}UploadId") == container.upload_id
            container.cancel(transport)
            assert transport.get(url, params={"uploadId": container.upload_id}, timeout=10).status_code == 404
        else:
            payload = bytes(range(256)) * (PART // 256) + b"\x00tail\xff"
            path.write_bytes(payload)
            chunk_size = PART if scenario == "complete" else PART - 1
            try:
                transfer_manager.upload_chunks_concurrently(
                    str(path), blob, content_type=TYPE, chunk_size=chunk_size,
                    worker_type=transfer_manager.THREAD, max_workers=2, retry=None,
                )
            except InvalidResponse as error:
                if scenario != "undersized":
                    raise
                assert error.response.status_code == 400
                assert ET.fromstring(error.response.content).findtext("{*}Code") == "InvalidArgument"
                assert events[-2:] == [("POST", 400), ("DELETE", 204)], events
            else:
                assert scenario == "complete"
                assert events[-1] == ("POST", 200), events
            assert events.count(("PUT", 200)) == 2, events

        listing = transport.get(bucket + "?uploads", timeout=10)
        listing.raise_for_status()
        root = ET.fromstring(listing.content)
        assert root.tag.endswith("ListMultipartUploadsResult") and not root.findall(".//{*}Upload")
        read = transport.get(url, timeout=10)
        if scenario == "complete":
            assert read.status_code == 200 and read.content == payload
            assert read.headers["Content-Type"] == TYPE
            blob.reload(retry=None, timeout=10)
            assert blob.metadata["origin"] == "python-sdk"
        else:
            assert ("DELETE", 204) in events and read.status_code == 404, events


if __name__ == "__main__":
    if not __debug__:
        sys.exit("SDK assertions require Python optimization disabled")
    scenarios = ["complete", "cancel", "undersized"]
    observe(Path(sys.argv[1]).resolve(), False, "emulator", scenarios, exercise,
            {"storage": {"maxObjectBytes": 2 * PART}})
    print(f"storage-xml-mpu-sdk: {len(scenarios)} scenarios, 0 failures")
