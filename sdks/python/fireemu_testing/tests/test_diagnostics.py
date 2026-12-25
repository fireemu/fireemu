import contextlib
import io
import random
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

import fireemu_testing as sdk

SCRIPT = r"""#!/usr/bin/env python3
import http.server, json, os, sys
from pathlib import Path

def emit(data):
    os.write(2, data)

emit(b'fireemu up\nREADY\n\nprefix warning: hidden\nwarn')
emit(b'ing: start\n')
if sys.argv[0].endswith('fail'):
    emit(b'fatal detail')
    import subprocess
    root = Path(sys.argv[sys.argv.index('--ready-file') + 1]).parent
    subprocess.Popen([sys.executable, '-c',
        'import os,sys,time\nfor _ in range(300):\n if not os.path.isdir(sys.argv[1]): break\n time.sleep(.02)', str(root)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    sys.exit(2)

emit(b'no')

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        emit(b'te: late\r\n')
        self.reply()

    def do_POST(self):
        emit(b'warning: tail')
        self.reply()

    def reply(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *args):
        pass

server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
ready = Path(sys.argv[sys.argv.index('--ready-file') + 1])
ready.write_text(json.dumps(dict(schemaVersion=1, pid=os.getpid(),
    controlUrl='http://127.0.0.1:%d' % server.server_port, controlToken='test')))
server.serve_forever()
"""


class DiagnosticsTests(unittest.TestCase):
    def test_worlds(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as output:
            def run(name):
                binary = Path(directory, name)
                binary.write_text(SCRIPT)
                binary.chmod(0o700)
                with sdk.create_test_world(binary_path=binary) as world:
                    stream = world._proc.stderr
                self.assertTrue(stream.closed)
                self.assertFalse(world._reader.is_alive())
                self.assertFalse(world._dir.exists())

            with ThreadPoolExecutor(2) as pool:
                list(pool.map(run, ["one", "two"]))
            self.assertCountEqual(output.getvalue().splitlines(True),
                                  ["warning: start\n", "note: late\r\n", "warning: tail\n"] * 2)
            start = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, r"(?s)fireemu up.*fatal detail"):
                run("fail")
            self.assertLess(time.monotonic() - start, 4)

    def test_bounds(self):
        output = io.StringIO()
        reader = sdk._Diagnostics(output)
        reader.write(b"ignored:" + b"x" * 200000)
        self.assertLessEqual(len(reader.pending), 8)
        reader.write(b"\nwarning:")
        reader.write(b"a" * 200000)
        self.assertEqual(len(reader.pending), 128 * 1024)
        reader.write(b"more\nnote: next\n")
        expected = "warning:" + "a" * (128 * 1024 - 8) + "\nnote: next\n"
        self.assertEqual(len(output.getvalue()), len(expected))
        self.assertEqual(output.getvalue(), expected)

    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory, "broken")
            binary.write_text("#!/bin/sh\nexit 2\n")
            binary.chmod(0o700)
            with patch.object(Path, "read_text", side_effect=OSError()):
                with self.assertRaisesRegex(RuntimeError, "exited before"):
                    sdk.create_test_world(binary_path=binary)

    def test_chunks(self):
        for error in (OSError, ValueError, AttributeError):
            sink = Mock()
            sink.write.side_effect = [error(), None]
            reader = sdk._Diagnostics(sink)
            reader.write(b"note: lost\nwarning: next\n")
            sink.write.assert_called_with("warning: next\n")

        output = io.StringIO()
        reader = sdk._Diagnostics(output)
        reader.write(b"warning: bad \xff\nnote: partial")
        self.assertEqual(output.getvalue(), "warning: bad \ufffd\n")
        reader.finish()
        self.assertEqual(output.getvalue(), "warning: bad \ufffd\nnote: partial\n")

        rng = random.Random(41)
        for prefix in ("warning:", "note:", "info warning:", " Warning:", "note"):
            for ending in ("\n", "\r\n", ""):
                line = prefix + "界" * 24000
                raw = ("READY\n" + line + ending).encode()
                for size in (1, 0, len(raw)):
                    output = io.StringIO()
                    reader = sdk._Diagnostics(output)
                    offset = 0
                    while offset < len(raw):
                        width = size or rng.randint(1, 1024)
                        reader.write(raw[offset:offset + width])
                        offset += width
                    reader.finish()
                    expected = line + (ending or "\n") if prefix in ("warning:", "note:") else ""
                    self.assertEqual(len(output.getvalue()), len(expected))
                    self.assertEqual(output.getvalue(), expected)

    def test_log_failure(self):
        for failure in ("open", "write", "close"):
            path = Mock()
            log = path.open.return_value
            log.close.side_effect = OSError()
            if failure == "open":
                path.open.side_effect = OSError()
            if failure == "write":
                log.write.side_effect = OSError()
            with contextlib.redirect_stderr(io.StringIO()) as output:
                sdk._drain_stderr(io.BytesIO(b"note: ok\n"), path)
            self.assertEqual(output.getvalue(), "note: ok\n")
