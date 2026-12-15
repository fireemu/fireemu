"""Native HTTP regressions for the non-Firestore JSON adapters."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from rest_json_errors import FIXTURE, FN_HOSTS, daemon, request, sample, seed_object

CLI = Path(__file__).resolve().parents[2] / "build/femu_cli"


class JsonErrors(unittest.TestCase):
    def test_hub_message(self):
        with daemon(CLI, "emulator", False) as (hosts, state):
            self.assertEqual(request(hosts, state, "Hub_export", b'{\n"x":}'), [
                400, "application/json", '{\n  "message": "the export request body is not JSON: expected value at line 2 column 5"\n}'])

    def test_multipart_metadata(self):
        with daemon(CLI, "emulator", False) as (hosts, state):
            for route in ("Storage_multipart", "Storage_firebaseMultipart"):
                for body, status in [(b"", 400), (b"[]", 200), (b"false", 200)]:
                    with self.subTest(route=route, body=body):
                        self.assertEqual(request(hosts, state, route, body)[0], status)

    def test_optional_copy_metadata(self):
        with daemon(CLI, "emulator", False) as (hosts, state):
            seed_object(hosts)
            for route in ("Storage_copyTo", "Storage_rewriteTo"):
                with self.subTest(route=route):
                    self.assertEqual(request(hosts, state, route, b"{")[0], 200)

    def test_lookup_error_order(self):
        with daemon(CLI, "emulator", False) as (hosts, state):
            self.assertEqual(request(hosts, state, "Auth_lookup", b""), [
                400, "application/json; charset=utf-8", '{"error":{"code":400,"errors":[{"domain":"global","message":"MISSING_ID_TOKEN","reason":"invalid"}],"message":"MISSING_ID_TOKEN"}}'])

    def test_required_fields(self):
        with daemon(CLI, "emulator", False) as (hosts, state):
            for route, body, expected in [
                ("Auth_verifyPassword", b"{}", "MISSING_EMAIL"),
                ("Auth_lookup", b"false", "MISSING_ID_TOKEN"),
                ("Auth_mfaEnrollment:start", b"[]", "INVALID_ID_TOKEN"),
                ("Auth_accounts:lookup", b"{}", "MISSING_ID_TOKEN"),
                ("Auth_signUp", b'{"email":[]}', "INVALID_ARGUMENT : email must be a string"),
                ("Auth_signInWithEmailLink", b"{}", "MISSING_EMAIL"),
                ("Auth_sendVerificationCode", b"{}", "MISSING_PHONE_NUMBER"),
                ("Auth_createAuthUri", b"{}", "MISSING_IDENTIFIER"),
                ("Auth_token", b"{}", "MISSING_GRANT_TYPE"),
                ("Control_snapshots", b"{}", "INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required"),
                ("Control_snapshots/missing:restore", b"{}", 'NOT_FOUND : no snapshot "missing"'),
                ("Control_clock:resume", b"[]", "INVALID_ARGUMENT : the body must be a JSON object"),
                ("Control_rules", b"{}", "INVALID_ARGUMENT : body.source (rules text) is required"),
                ("Control_sessions/default/faultPlan", b"", "INVALID_ARGUMENT : rules must be an array"),
                ("Control_pubsub/topics/t:publish", b"{}", "NOT_FOUND : no functions runtime is configured"),
            ]:
                with self.subTest(route=route):
                    status, _, response = request(hosts, state, route, body)
                    self.assertEqual(status, 404 if expected.startswith("NOT_FOUND") else 400)
                    self.assertEqual(json.loads(response)["error"]["message"], expected)

    def test_admin_and_appcheck(self):
        with daemon(CLI, "emulator", False) as (hosts, state):
            for route, body, status, message in [
                ("AppCheck_exchangev1", b'{"z":0,"a":1}', 400, "unknown request field a"),
                ("AppCheck_register", b"[", 400, "the request body must be one JSON object"),
                ("Auth_ProjectCookie", b"false", 400, "MISSING_ID_TOKEN"),
                ("Auth_accounts", b"[]", 200, None),
                ("Auth_accounts", b'{"email":[]}', 400, "INVALID_ARGUMENT : email must be a string"),
                ("Auth_patchTenant", b'{"extra":0}', 200, None),
                ("Auth_createTenant", b'{"extra":0}', 200, None),
            ]:
                with self.subTest(route=route, body=body):
                    code, media, response = request(hosts, state, route, body)
                    self.assertEqual(code, status)
                    if message:
                        self.assertEqual(media, "application/json; charset=utf-8")
                        self.assertEqual(json.loads(response)["error"]["message"], message)

    def test_unregistered(self):
        with daemon(CLI, "strict", False) as (hosts, state):
            status, _, response = request(hosts, state, "Auth_update", b"{}")
            self.assertEqual(status, 403)
            self.assertEqual(response, json.dumps(json.loads(response), separators=(",", ":"), sort_keys=True))

    @unittest.skipUnless(os.environ.get("FEMU_FUNCTIONS_SDK"), "requires Functions SDK")
    def test_https_scalar(self):
        def exercise(info, root, rows):
            tasks = {"Tasks": info["environment"][FN_HOSTS["Tasks"]]}
            for path, body in [("", b'{"z":0,"a":0}'), ("task", b'{"task":{"a":0}}'),
                               ("task.http_request", b'{"task":{"httpRequest":{"a":0}}}')]:
                with self.subTest(path=path):
                    code, _, text = request(tasks, info, "Tasks_queues/queue/tasks", body)
                    self.assertEqual(code, 400)
                    error = json.loads(text)["error"]
                    self.assertIn('Unknown name "a"', error["message"])
                    violation = error["details"][0]["fieldViolations"][0]
                    self.assertEqual(violation.get("field", ""), path)
                    self.assertEqual(violation["description"], error["message"])
            hosts = {"Functions": info["environment"][FN_HOSTS["Functions"]]}
            status, content_type, body = request(hosts, info, "Functions_plain", b"false")
            self.assertEqual((status, content_type), (400, "text/html; charset=utf-8"))
            self.assertIn("<pre>Bad Request</pre>", body)

        with tempfile.TemporaryDirectory() as tmp:
            sample(CLI, False, Path(os.environ["FEMU_FUNCTIONS_SDK"]).resolve(), Path(tmp), "strict", [],
                   fixture=FIXTURE, observe=exercise)


if __name__ == "__main__":
    unittest.main()
