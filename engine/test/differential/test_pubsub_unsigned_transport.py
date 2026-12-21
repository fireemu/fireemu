"""Check the unsigned Pub/Sub probe against a scripted HTTP/1.1 peer."""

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

import pubsub_rest_unsigned as pubsub


@contextmanager
def peer(replies):
    requests, sockets, at_stop = [], [], []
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

        def handle_request(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            requests.append((self.command, self.path, body, self.headers["Content-Type"]))
            if len(requests) > len(replies):
                self.close_connection = True
                return
            action, payload = replies[len(requests) - 1]
            if action == "Disconnect":
                self.close_connection = True
                return
            data = b"[" if action == "Malformed" else json.dumps(payload).encode()
            self.send_response(400 if action.startswith("Reject") else 200)
            if action.endswith("Close"):
                self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_PUT = do_PATCH = do_POST = do_GET = handle_request

    @contextmanager
    def server(binary, profile, reference):
        try:
            yield f"127.0.0.1:{listener.server_port}"
        finally:
            at_stop.append([sock.fileno() for sock in sockets])

    with HTTPServer(("127.0.0.1", int(os.environ.get("PUBSUB_TEST_PORT", 0))), Handler) as listener:
        thread = Thread(target=listener.serve_forever, args=(0.01,))
        thread.start()
        try:
            with patch.object(pubsub, "server", server), patch.object(socket, "create_connection", record_connection):
                yield requests, at_stop
        finally:
            for sock in sockets:
                sock.close()
            listener.shutdown()
            thread.join()


TOPICS = [("PUT", pubsub.TOPIC, b"{}"), ("PUT", pubsub.DEAD_LETTER_TOPIC, b"{}")]
SUB = pubsub.ROOT + "/subscriptions/case-000"
RAW_PULL = b' {"maxMessages":-0,"maxMessages":1} '


def scenario(operation):
    requests = TOPICS.copy()
    replies = [("OK", {}), ("OK", {})]
    topic = pubsub.TOPIC[4:]
    if operation == "Create":
        number = "-0"
        requests.append(("PUT", SUB, f'{{"topic": "{topic}", "ackDeadlineSeconds": -0}}'.encode()))
    else:
        requests.append(("PUT", SUB, json.dumps({"topic": topic, "ackDeadlineSeconds": 30}).encode()))
        replies.append(("OK", {"ackDeadlineSeconds": 30}))
        if operation == "PullBody":
            requests.append(("POST", pubsub.TOPIC + ":publish", b'{"messages": [{"data": "YQ=="}, {"data": "Yg=="}]}'))
            replies.append(("OK", {"messageIds": ["1", "2"]}))
            requests.append(("POST", SUB + ":pull", RAW_PULL))
            requests.append(("POST", SUB + ":pull", b'{"returnImmediately": true, "maxMessages": 10}'))
            return requests, replies, RAW_PULL.decode()
        number = "18446744073709551615"
        requests.append(("PATCH", SUB, b'{"subscription": {"ackDeadlineSeconds": 18446744073709551615}, "updateMask": "ackDeadlineSeconds"}'))
    requests.append(("GET", SUB, b""))
    return requests, replies, number


class PubSubUnsignedTransport(unittest.TestCase):
    def test_sequential_requests(self):
        with pubsub.TABLE.with_name("pubsub-transport.tsv").open() as table:
            for row in csv.DictReader(table, delimiter="\t"):
                operation, previous, last = row["Operation"], row["Previous"], row["Last"]
                expected, replies, number = scenario(operation)
                replies.extend(((previous, {"step": 1}), (last, {"step": 2})))
                with self.subTest(**row), peer(replies) as (requests, at_stop):
                    failure = {"Disconnect": RemoteDisconnected, "Malformed": json.JSONDecodeError}.get(last)
                    with self.assertRaises(failure) if failure else nullcontext():
                        result = pubsub.observe("fixture", "emulator", False, [(operation, number)])
                        outcomes = []
                        for action, payload in replies[-2:]:
                            if action.startswith("Reject"):
                                outcomes.append((400, payload))
                            else:
                                outcomes.append((200, () if operation == "PullBody" else payload))
                        self.assertEqual(result, [tuple(outcomes)])
                    self.assertEqual(requests, [(*req, "application/json") for req in expected])
                    self.assertEqual(at_stop, [[-1, -1] if previous.endswith("Close") else [-1]])

    def test_independent_emulator_lifetimes(self):
        with peer([("OK", {})] * 4) as (requests, at_stop):
            for reference in (True, False):
                self.assertEqual(pubsub.observe("fixture", "strict", reference, []), [])
            self.assertEqual(len(requests), 4)
            self.assertEqual(at_stop, [[-1], [-1, -1]])

    def test_setup_rejection_closes_before_stop(self):
        with peer([("Reject", {"error": "topic"})]) as (requests, at_stop):
            with self.assertRaisesRegex(AssertionError, "topic"):
                pubsub.observe("fixture", "strict", True, [])
            self.assertEqual(len(requests), 1)
            self.assertEqual(at_stop, [[-1]])

    def test_connect_failure_is_not_retried(self):
        failure = OSError(errno.EADDRNOTAVAIL, "address unavailable")
        with patch.object(pubsub, "server", return_value=nullcontext("127.0.0.1:0")):
            with patch.object(socket, "create_connection", side_effect=failure) as connect:
                with self.assertRaises(OSError) as raised:
                    pubsub.observe("fixture", "strict", True, [])
        self.assertIs(raised.exception, failure)
        connect.assert_called_once()
        self.assertEqual(connect.call_args.args[:2], (("127.0.0.1", 0), 5))


if __name__ == "__main__":
    unittest.main()
