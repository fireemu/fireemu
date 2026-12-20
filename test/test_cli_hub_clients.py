"""Local CLI validation without a running suite."""
import json
import os
from pathlib import Path
import socketserver
import subprocess
import threading
import tempfile
import unittest


class Clients(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "hub-demo-app.json"

    def invoke(self, *args):
        return subprocess.run([Path("build/femu_cli").resolve(), *args], cwd=self.root,
                              capture_output=True, env=dict(os.environ, TMPDIR=str(self.root)), timeout=8)

    def test_locator(self):
        self.file.write_text('{"fireemuEnvironment":{"PATH":"bad","GCLOUD_PROJECT":"demo-app"}}')
        self.assertEqual(self.invoke("env").stdout, b"GCLOUD_PROJECT=demo-app\n")
        self.file.chmod(0o666)
        self.assertEqual(self.invoke("env").returncode, 1)
        self.file.rename(self.root / "other")
        self.file.symlink_to("other")
        self.assertEqual(self.invoke("env").returncode, 1)

    def test_target(self):
        for origin in ("http://192.0.2.1:80", "https://localhost:80", "http://localhost:80@other"):
            self.file.write_text(json.dumps(dict(fireemuControlUrl=origin, fireemuControlToken="fixture")))
            self.assertIn(b"origin", self.invoke("clock").stderr)
        self.assertEqual(self.invoke("ctl", "GET", "/x\r\ny").returncode, 2)

    def test_size_and_token(self):
        self.file.write_bytes(b" " * 65537)
        self.assertIn(b"larger than", self.invoke("env").stderr)
        for token in ("", "a\r\nb", "a\0b"):
            self.file.write_text(json.dumps(dict(fireemuControlUrl="http://127.0.0.1:1", fireemuControlToken=token)))
            self.assertIn(b"no control token", self.invoke("clock").stderr)

    def test_response_framing(self):
        class Response(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(5)
                while self.rfile.readline(4096) not in (b"", b"\r\n"):
                    pass
                self.wfile.write(self.server.reply)

        cases = [
            (b"Content-Length: \t3 \t", b"abc", None),
            (b"Content-Length: 3\r\ncontent-length: 03", b"abc", None),
            (b"Content-Length: 3\r\nContent-Length: 4", b"abc", b"conflicting Content-Length headers"),
            (b"Content-Length: \t", b"abc", b"malformed Content-Length header"),
            (b"Content-Length: +3", b"abc", b"malformed Content-Length header"),
            (b"Content-Length: 18446744073709551616", b"", b"Content-Length overflow"),
            (b"Content-Length: 4", b"abc", b"truncated or mismatched HTTP response body"),
            (b"Transfer-Encoding: Chunked", b"1;ext\r\na\r\n2\r\nbc\r\n0\r\n\r\n", None),
            (b"Transfer-Encoding: chunked", b"3\nabc\n0\n", None),
            (b"Transfer-Encoding: chunked", b"4\r\nabc", b"invalid chunked encoding"),
        ]
        for header, body, diagnostic in cases:
            with self.subTest(header=header, body=body), socketserver.TCPServer(("127.0.0.1", 0), Response) as server:
                server.reply = b"HTTP/1.1 200 OK\r\n" + header + b"\r\n\r\n" + body
                server.timeout = 5
                origin = "http://127.0.0.1:%d" % server.server_address[1]
                self.file.write_text(json.dumps(dict(fireemuControlUrl=origin, fireemuControlToken="fixture")))
                thread = threading.Thread(target=server.handle_request)
                thread.start()
                try:
                    result = self.invoke("ctl", "GET", "/framing")
                finally:
                    thread.join()
                if diagnostic:
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(diagnostic, result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, b"abc\n")

    def test_destination(self):
        (self.root / "data").mkdir()
        (self.root / "data/file").touch()
        self.assertIn(b"not empty", self.invoke("emulators:export", "data").stderr)


if __name__ == "__main__":
    unittest.main()
