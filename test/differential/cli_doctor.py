"""Compare doctor diagnostics with the same installed runner and control endpoint."""
import csv
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
import time


def resource_fixture(compare, env, native):
    observed = []
    payload = json.dumps({"complete": False, "errors": ["partial"], "services": [{
        "service": "auth",
        "gauges": [{"id": "records", "measure": "items", "current": 5, "limit": 7, "reclaimable": 2}],
        "refusals": [{"reason": "full", "count": 3}, {"reason": "unused", "count": 0}],
        "roots": {"items": [{"kind": "queue", "id": "q", "outstanding": True, "count": 1, "bytes": 4}],
                  "truncated": True, "total": 2},
    }]}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            observed.append((self.path, self.headers.get("Authorization")))
            self.send_response_only(200)
            self.end_headers()
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            env["FIREEMU_CONTROL_TOKEN"] = "test-1_2.3"
            code, out, _ = compare("--connect", "http://127.0.0.1:%d/ignored" % server.server_port)
            assert observed == [("/v1/sessions/default/resources", "Bearer test-1_2.3")] * 2
            assert code == 0 and b"refused full x3" in out and b"outstanding queue q" in out
            assert b"5 / 7 (reclaimable 2)" in out and b"root list truncated (1 of 2)" in out
            url = "http://127.0.0.1:%d" % server.server_port
            payload = b'{"complete":true}\x00junk'
            assert compare("--connect", url)[0] != 0
            header = b"HTTP/1.0 200 OK\r\n\r\n"
            for excess in (0, 1):
                payload = b'{"complete":true}'.ljust(16 * 1024 * 1024 - len(header) + excess)
                result = subprocess.run([native, "doctor", "--connect", url], env=env, capture_output=True, timeout=35)
                assert result.returncode == excess
                assert (b"16 MiB" in result.stderr) == bool(excess)
        finally:
            env.pop("FIREEMU_CONTROL_TOKEN", None)
            server.shutdown()
            thread.join()


def main(native, rust):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        runner = root / "index.mjs"
        runner.touch()
        support = root / "callable-app-check.mjs"
        node = root / "tools/image/node/20/bin/node"
        node.parent.mkdir(parents=True)
        node.write_text('#!/bin/sh\nif [ "$1" = --version ]; then echo v20.0.0; else echo false; fi\n')
        node.chmod(0o700)
        env = dict(os.environ, FIREEMU_RUNNER_NODE=str(runner))
        env.pop("FIREEMU_CONTROL_TOKEN", None)

        def compare(*args):
            def run(binary):
                p = subprocess.run([binary, "doctor", *args], env=env, cwd=root,
                                   capture_output=True, timeout=35)
                out = p.stdout
                if out.startswith(b"ok fireemu "):
                    # The native app embeds the UI even when the Rust workspace lacks ui/dist.
                    bundled = b"ok ui bundle                   bundled\n"
                    placeholder = b"-- ui bundle                   not bundled (placeholder page)\n"
                    remedy = (b"ui bundle: this binary was compiled without the single-page app. A release build embeds it; "
                              b"from a source tree run `pnpm -C ui install && pnpm -C ui build` and rebuild\n")
                    if binary == rust and placeholder in out:
                        assert remedy in out
                        out = out.replace(placeholder, bundled).replace(remedy, b"")
                        out = out.replace(b"emulator)\n\n\nconnected", b"emulator)\n\nconnected")
                        if out.endswith(b"emulator)\n\n"):
                            out = out[:-1]
                    assert bundled in out and remedy not in out
                out = re.sub(rb"(process\.resident_set_bytes\s+process\s+)\d+", rb"\1<rss>", out)
                return p.returncode, out, p.stderr
            expected = run(rust)
            actual = run(native)
            assert actual == expected, (args, actual, expected)
            return actual

        table = Path(__file__).resolve().parents[2] / "verification/pict/cli-doctor.tsv"
        with table.open() as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                support.write_text("const SUPPORTED_MAJORS = [6, 7];" if row["Runner"] == "valid" else "")
                env.pop("FIREEMU_NODE", None)
                env.update(PATH=os.environ["PATH"] if row["Node"] == "default" else "",
                           VOLTA_HOME=str(root) if row["Node"] == "volta" else "")
                if row["Node"] == "bad":
                    env["FIREEMU_NODE"] = "relative"
                compare(*{"offline": [], "invalid": ["--unknown"],
                          "remote": ["--connect", "http://example.invalid:80"]}[row["Mode"]])
        support.write_text("const SUPPORTED_MAJORS = [6, 7];")
        env["FIREEMU_NODE"] = str(node)
        env["FIREEMU_RUNNER_SCRIPT"] = str(root / "missing.mjs")
        compare()
        alias = dict(env, FIREEMU_RUNNER_SCRIPT=str(runner))
        del alias["FIREEMU_RUNNER_NODE"]
        result = subprocess.run([native, "doctor"], env=alias, cwd=root, capture_output=True, timeout=10)
        assert result.returncode == 0 and f"{runner} (FIREEMU_RUNNER_SCRIPT)".encode() in result.stdout
        del env["FIREEMU_RUNNER_SCRIPT"]
        (root / "broken").write_text("#!/bin/sh\nexit 1\n")
        (root / "broken").chmod(0o700)
        env["FIREEMU_NODE"] = str(root / "broken")
        compare()
        env["FIREEMU_NODE"] = str(node)
        ancestor = root / "search-only"
        (ancestor / "parent").mkdir(parents=True)
        ancestor.chmod(0o100)
        try:
            assert compare("--export-dir", "search-only/parent/new")[0] == 0
        finally:
            ancestor.chmod(0o700)
        (root / "empty").mkdir()
        (root / "link").symlink_to("empty")
        (root / "shared").mkdir()
        (root / "shared").chmod(0o777)
        for path in ("fresh/sub", "empty", "index.mjs", "link", "link/sub", "link/../sub", "shared/sub", "tools", "", "/"):
            compare("--export-dir", path)
        assert not (root / "fresh").exists() and not list((root / "empty").iterdir())
        (root / "tools/firebase-export-metadata.json").touch()
        compare("--export-dir", "tools")
        assert compare("--unknown")[0] == 2
        assert compare("--connect", "http://localhost:1", "--export-dir", "fresh")[0] == 2
        for url in ("https://localhost:1", "http://localhost", "http://localhost:65536"):
            compare("--connect", url)
        resource_fixture(compare, env, native)
        ready = root / "ready"
        with subprocess.Popen([rust, "up", "--only", "firestore", "--project", "demo-doctor",
                               "--owner-stdin", "--ready-file", ready, "--http-port", "0",
                               "--firestore-port", "0", "--hub-port", "auto", "--ui-port", "0",
                               "--logging-port", "0"], cwd=root, stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 20
                while not ready.exists():
                    assert child.poll() is None and time.monotonic() < deadline
                    time.sleep(.02)
                url = json.loads(ready.read_text())["controlUrl"]
                code, out, _ = compare("--connect", url)
                assert code == 0 and b"connected to " in out
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
