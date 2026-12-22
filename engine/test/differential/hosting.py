#!/usr/bin/env python3
"""Compare Hosting over HTTP with Fireemu 0.79.3, including multisite and the UI."""
from contextlib import closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
SITE = {
    "public": "www", "target": "primary", "cleanUrls": True, "trailingSlash": False,
    "ignore": ["**/hidden.txt"], "i18n": {"root": "languages"},
    "redirects": [{"source": "/old/:id", "destination": "/new/:id", "type": 302},
                  {"regex": "^/go[0-9]+$", "destination": "/landing"}],
    "headers": [{"source": "**", "headers": [{"key": "X-Fixture", "value": "ok"}]}],
    "rewrites": [{"source": "/spa/**", "destination": "/index.html"},
                 {"source": "/api/**", "function": "probe"},
                 {"source": "/run", "run": {"serviceId": "local"}}],
}


def fetch(url, path, method="GET", headers=None):
    addr = urlsplit(url)
    with closing(HTTPConnection(addr.hostname, addr.port, timeout=5)) as client:
        client.request(method, path, headers=headers or {})
        reply = client.getresponse()
        return (reply.status, reply.read(), {k.lower(): v for k, v in reply.getheaders()
                if k.lower() in {"content-type", "etag", "location", "vary", "x-fixture",
                                 "content-range", "content-encoding", "accept-ranges"}})


def observe(binary, root, sdk=None, is_reference=False):
    ready = root / "ready.json"
    ready.unlink(missing_ok=True)
    args = [str(binary), "up", "--only", "hosting,functions" if sdk else "hosting",
            "--firebase-json", str(root / "firebase.json"), "--project", "demo-hosting",
            "--hosting-port", "0", "--http-port", "0", "--ui-port", "auto",
            "--hub-port", "auto", "--ready-file", str(ready)]
    if sdk:
        args += ["--functions", str(root / "functions"), "--functions-port", "0"]
        if not is_reference:
            args += ["--runner-script", str(ROOT / "tools/runner-node/femu_runner.mjs")]
    with (root / "log").open("wb") as log:
        proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 15
            while not ready.exists():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise AssertionError((binary, (root / "log").read_text()))
                time.sleep(0.03)
            state = json.loads(ready.read_text())
            first, second = state["hostingSites"]
            assert [first["site"], second["site"]] == ["main-site", "second"]
            url = state["hostingUrl"]
            assert first["url"] == url and second["url"] != url
            assert state["environment"]["FIREEMU_HOSTING_HOST"] == urlsplit(url).netloc
            hub = "http://" + state["environment"]["FIREBASE_EMULATOR_HUB"]
            status, body, _ = fetch(hub, "/emulators")
            assert status == 200, (status, body)
            entry = json.loads(body)["hosting"]
            assert entry["port"] == urlsplit(url).port
            assert entry["reservedPorts"] == [urlsplit(second["url"]).port]
            results = {p: fetch(url, p) for p in (
                "/", "/page", "/page/", "/page.html?x=1", "/dir", "/dir/", "/missing",
                "/old/123?from=1", "/go42", "/hidden.txt", "/outside", "/spa/home",
                "/api/hello", "/run", "/__/firebase/init.json", "/__/firebase/init.js",
                "/__/firebase/init.js?useEmulator=true", "/app.js", "/image.png")}
            assert results["/api/hello"][0] == (200 if sdk else 503)
            results["HEAD"] = fetch(url, "/page", "HEAD")
            results["localized"] = fetch(url, "/page", headers={"Accept-Language": "fr"})
            results["range"] = fetch(url, "/app.js", headers={"Range": "bytes=1-3"})
            results["cached"] = fetch(url, "/spa/home", headers={"If-None-Match": results["/"][2]["etag"]})
            results["second"] = fetch(second["url"], "/")
            results["second-slash"] = fetch(second["url"], "/dir")
            status, data, _ = fetch(state["uiUrl"], "/ui/api/hosting",
                                    headers={"Authorization": "Bearer " + state["controlToken"]})
            assert status == 200, (status, data)
            info = json.loads(data)
            assert info.pop("url") == url
            results["ui"] = info
            if sdk:
                del results["/__/firebase/init.js?useEmulator=true"]
            return results
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def main():
    native = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "build/femu_cli"
    reference = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("FIREEMU_REFERENCE")
    if not reference:
        sys.exit("Pass the reference executable as the second argument, or set FIREEMU_REFERENCE")
    reference = Path(reference).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "firebase.json").write_text(json.dumps({"hosting": [SITE, {"site": "second", "public": "two",
            "trailingSlash": True}], "emulators": {"hosting": {"host": "127.0.0.1", "port": 0}}}))
        (root / ".firebaserc").write_text(json.dumps({"targets": {"demo-hosting": {"hosting": {"primary": ["main-site"]}}}}))
        for key in ["www/index.html", "www/page.html", "www/dir/index.html", "www/404.html", "www/hidden.txt",
                    "www/app.js", "www/image.png", "www/languages/fr/page.html", "two/index.html", "two/dir/index.html"]:
            file = root / key
            file.parent.mkdir(exist_ok=True, parents=True)
            file.write_text(key)
        (root / "www/outside").symlink_to(root / "firebase.json")
        modes = [None]
        explicit_sdk = len(sys.argv) > 3
        sdk = Path(sys.argv[3]).resolve() if explicit_sdk else Path.home() / "work/firebase-emulator/tools/sdk-smoke/node_modules"
        if (sdk / "firebase-functions/package.json").is_file():
            src = root / "functions"
            src.mkdir()
            (src / "node_modules").symlink_to(sdk, target_is_directory=True)
            (src / "package.json").write_text('{"name":"hosting-fixture","main":"index.cjs"}')
            (src / "index.cjs").write_text("""const {onRequest}=require('firebase-functions/v2/https');
exports.probe=onRequest((req,res)=>res.set('etag','"fn-tag"').set('content-type','text/plain; charset=utf-8').end(req.headers['x-original-url']));""")
            modes.append(sdk)
        elif explicit_sdk:
            raise FileNotFoundError(f"firebase-functions/package.json not found under explicit SDK path: {sdk}")
        for sdk in modes:
            expected = observe(reference, root, sdk, is_reference=True)
            actual = observe(native, root, sdk)
            delta = {k: (expected[k], actual[k]) for k in expected if expected[k] != actual[k]}
            assert not delta, delta
            print(f"Hosting: {len(expected)} comparisons passed (Functions runtime: {bool(sdk)})")


if __name__ == "__main__":
    main()
