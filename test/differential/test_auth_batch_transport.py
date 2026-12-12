"""Exercise account POSTs against a loopback peer with scripted HTTP/1.1 responses."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from threading import Thread
import unittest

import cli_auth_file_roundtrip as auth


@contextmanager
def peer():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 2

        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.client_address, self.path, body))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    with HTTPServer(("127.0.0.1", int(os.environ.get("AUTH_TEST_PORT", 0))), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield f"127.0.0.1:{server.server_port}", requests
        finally:
            server.shutdown()
            thread.join()


class AuthBatchTransport(unittest.TestCase):
    def test_consecutive_posts_share_a_connection(self):
        with peer() as (address, requests):
            with auth.AuthClient(address) as client:
                self.assertEqual(client.request(":batchCreate", {"users": []}), (200, {}))
                self.assertEqual(client.request(":lookup", {}), (200, {}))
            self.assertEqual(len(requests), 2)
            self.assertEqual(requests[0][0], requests[1][0])


if __name__ == "__main__":
    unittest.main()
