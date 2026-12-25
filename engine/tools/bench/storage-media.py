"""Run with build/femu_cli exec --only storage --storage-port 0 --project demo-app -- python3 tools/bench/storage-media.py."""

import http.client
import os
import statistics
import time

payload = bytes(range(256)) * 64
base = "/storage/v1/b/demo-app.appspot.com/o"
headers = {"Authorization": "Bearer owner", "Content-Type": "application/octet-stream"}
connection = http.client.HTTPConnection(os.environ["FIREBASE_STORAGE_EMULATOR_HOST"], timeout=10)


def request(method, path, body):
    connection.request(method, path, body, headers)
    response = connection.getresponse()
    data = response.read()
    if response.status != 200 or (method == "GET" and data != payload):
        raise RuntimeError((response.status, data[:200]))


try:
    for args in [
        ("POST", "/upload" + base + "?uploadType=media&name=x", payload),
        ("GET", base + "/x?alt=media", None),
    ]:
        for _ in range(100):
            request(*args)
        rates = []
        for _ in range(5):
            start = time.perf_counter()
            for _ in range(2000):
                request(*args)
            rates.append(round(2000 / (time.perf_counter() - start)))
        print(args[0], statistics.median(rates), "req/s", rates, flush=True)
finally:
    connection.close()
