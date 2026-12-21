"""Exercise account POSTs against a loopback peer with scripted HTTP/1.1 responses."""

from contextlib import contextmanager, nullcontext
import csv
import errno
from http.client import RemoteDisconnected
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
from threading import Thread
import unittest
from unittest.mock import patch

import cli_auth_file_roundtrip as auth


@contextmanager
def peer(first, last):
    requests = []
    sockets = []
    connect = socket.create_connection

    def record_connection(*args, **kwargs):
        sock = connect(*args, **kwargs)
        sockets.append(sock)
        return sock

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 5

        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.client_address, self.path, body, self.headers))
            action = first if len(requests) == 1 else last
            if action == "Disconnect":
                self.close_connection = True
                return
            data = b"[" if action == "Malformed" else json.dumps({"n": len(requests)}).encode()
            self.send_response(400 if action.startswith("Reject") else 200)
            if action.endswith("Close"):
                self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", int(os.environ.get("AUTH_TEST_PORT", 0))), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            with patch.object(socket, "create_connection", record_connection):
                yield f"127.0.0.1:{server.server_port}", requests, sockets
        finally:
            for sock in sockets:
                sock.close()
            server.shutdown()
            thread.join()


class AuthBatchTransport(unittest.TestCase):
    def test_sequential_posts(self):
        with (auth.ROOT / "verification/pict/auth-batch-transport.tsv").open() as table:
            for row in csv.DictReader(table, delimiter="\t"):
                first, last, body = row["First"], row["Last"], row["Body"]
                with self.subTest(**row), peer(first, last) as (address, requests, sockets):
                    failure = {"Disconnect": RemoteDisconnected, "Malformed": json.JSONDecodeError}.get(last)
                    outcome = self.assertRaises(failure) if failure else nullcontext()
                    with outcome, auth.AuthClient(address) as client:
                        if body == "Json":
                            text = '{"users": []}'
                            result = client.request(":batchCreate", {"users": []})
                        else:
                            text = ' {"users":[-0]} ' if body == "Raw" else ""
                            result = client.request_json_text(":batchCreate", text)
                        self.assertEqual(result, (400 if first.startswith("Reject") else 200, {"n": 1}))
                        result = client.request(":lookup", {})
                        self.assertEqual(result, (400 if last == "Reject" else 200, {"n": 2}))
                    self.assertEqual([sock.fileno() for sock in sockets], [-1] * (2 if first.endswith("Close") else 1))
                    self.assertEqual(len(requests), 2)
                    self.assertEqual(requests[0][0] != requests[1][0], first.endswith("Close"))
                    self.assertEqual(requests[0][1:3], (auth.ROUTE + ":batchCreate", text.encode()))
                    self.assertEqual(requests[1][1:3], (auth.ROUTE + ":lookup", b"{}"))
                    for *_, headers in requests:
                        self.assertEqual(headers["Content-Type"], "application/json")
                        self.assertEqual(headers["Authorization"], "Bearer owner")

    def test_single_requests_remain_independent(self):
        with peer("OK", "OK") as (address, requests, sockets):
            self.assertEqual(auth.request(address, ":lookup", {}), (200, {"n": 1}))
            self.assertEqual(auth.request_json_text(address, ":lookup", " {} "), (200, {"n": 2}))
            self.assertEqual([sock.fileno() for sock in sockets], [-1, -1])
            self.assertNotEqual(requests[0][0], requests[1][0])
            self.assertEqual(requests[1][2], b" {} ")

    def test_connect_failure_is_reported_without_retry(self):
        failure = OSError(errno.EADDRNOTAVAIL, "address unavailable")
        with patch.object(socket, "create_connection", side_effect=failure) as connect:
            with self.assertRaises(OSError) as raised, auth.AuthClient("127.0.0.1:0") as client:
                client.request(":batchCreate", {"users": []})
        self.assertIs(raised.exception, failure)
        connect.assert_called_once()
        self.assertEqual(connect.call_args.args[1], 5)

    def test_requires_loopback(self):
        with self.assertRaisesRegex(AssertionError, "loopback"):
            auth.AuthClient("example.invalid")


if __name__ == "__main__":
    unittest.main()
