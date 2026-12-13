"""Local CLI validation without a running suite."""
import json
import os
from pathlib import Path
import subprocess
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

    def test_destination(self):
        (self.root / "data").mkdir()
        (self.root / "data/file").touch()
        self.assertIn(b"not empty", self.invoke("emulators:export", "data").stderr)


if __name__ == "__main__":
    unittest.main()
