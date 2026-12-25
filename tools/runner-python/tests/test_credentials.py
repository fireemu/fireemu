"""Unit tests for fireemu_runner.credentials anonymous fallback."""

from __future__ import annotations

import json
import os
import sys
import types
import unittest
from unittest import mock

from fireemu_runner import credentials


class _FakeAnonymousCredentials:
    pass


class _FakeDefaultCredentialsError(Exception):
    pass


class CredentialsFallbackTest(unittest.TestCase):
    def test_should_install_only_for_missing_sandbox_file_with_emulator_host(self):
        self.assertTrue(
            credentials._should_install(
                {
                    "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/nonexistent-fireemu-dir/no-credentials.json",
                    "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                }
            )
        )
        # Missing emulator host -> do not install
        self.assertFalse(
            credentials._should_install(
                {
                    "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/nonexistent-fireemu-dir/no-credentials.json",
                }
            )
        )
        # Non-sentinel filename -> do not install
        self.assertFalse(
            credentials._should_install(
                {
                    "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/nonexistent-fireemu-dir/real.json",
                    "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                }
            )
        )

    def test_should_install_for_existing_empty_sentinel_file_only(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            sentinel = os.path.join(tmp, "no-credentials.json")
            with open(sentinel, "w", encoding="utf-8") as f:
                f.write("{}")
            self.assertTrue(
                credentials._should_install(
                    {
                        "GOOGLE_APPLICATION_CREDENTIALS": sentinel,
                        "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                    }
                )
            )
            with open(sentinel, "w", encoding="utf-8") as f:
                f.write('{"type": "service_account", "project_id": "real"}')
            self.assertFalse(
                credentials._should_install(
                    {
                        "GOOGLE_APPLICATION_CREDENTIALS": sentinel,
                        "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                    }
                )
            )
            # The placeholder the daemon writes is a sentinel. The same file with any real value is not.
            for changed, expected in (({}, True), ({"client_id": "real"}, False), ({"refresh_token": "real"}, False),
                                      ({"quota_project_id": "real"}, False)):
                with self.subTest(changed=changed):
                    with open(sentinel, "w", encoding="utf-8") as f:
                        json.dump({**credentials._PLACEHOLDER, **changed}, f)
                    self.assertEqual(
                        credentials._should_install(
                            {
                                "GOOGLE_APPLICATION_CREDENTIALS": sentinel,
                                "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                            }
                        ),
                        expected,
                    )
            # Leading whitespace beyond the sentinel limit followed by real credentials must NOT be treated as sentinel.
            with open(sentinel, "w", encoding="utf-8") as f:
                f.write(" " * 300 + '{"type": "service_account"}')
            self.assertFalse(
                credentials._should_install(
                    {
                        "GOOGLE_APPLICATION_CREDENTIALS": sentinel,
                        "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                    }
                )
            )
            # Non-UTF-8 bytes must return False without raising UnicodeDecodeError.
            with open(sentinel, "wb") as f:
                f.write(b"\xff\xfe\x00\x01")
            self.assertFalse(
                credentials._should_install(
                    {
                        "GOOGLE_APPLICATION_CREDENTIALS": sentinel,
                        "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                    }
                )
            )
            # Directory at sentinel path must return False.
            os.remove(sentinel)
            os.mkdir(sentinel)
            self.assertFalse(
                credentials._should_install(
                    {
                        "GOOGLE_APPLICATION_CREDENTIALS": sentinel,
                        "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                    }
                )
            )

    def test_install_patches_google_auth_default_to_return_anonymous_credentials(self):
        fake_auth = types.ModuleType("google.auth")
        fake_creds = types.ModuleType("google.auth.credentials")
        fake_exc = types.ModuleType("google.auth.exceptions")
        fake_creds.AnonymousCredentials = _FakeAnonymousCredentials
        fake_exc.DefaultCredentialsError = _FakeDefaultCredentialsError

        def _failing_default(*args, **kwargs):
            raise _FakeDefaultCredentialsError("no-credentials.json not found")

        fake_auth.default = _failing_default
        fake_google = types.ModuleType("google")
        fake_google.auth = fake_auth

        env = {
            "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/fireemu-runner-test/no-credentials.json",
            "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
            "GOOGLE_CLOUD_PROJECT": "demo-app",
        }
        with mock.patch.dict(
            sys.modules,
            {
                "google": fake_google,
                "google.auth": fake_auth,
                "google.auth.credentials": fake_creds,
                "google.auth.exceptions": fake_exc,
            },
        ), mock.patch.dict(os.environ, env, clear=True):
            self.assertTrue(credentials.install_from_environment(os.environ))
            creds, project = fake_auth.default()
            self.assertIsInstance(creds, _FakeAnonymousCredentials)
            self.assertEqual(project, "demo-app")

    def test_placeholder_file_never_reaches_the_original_default(self):
        import tempfile

        fake_auth = types.ModuleType("google.auth")
        fake_creds = types.ModuleType("google.auth.credentials")
        fake_creds.AnonymousCredentials = _FakeAnonymousCredentials
        fake_auth.default = lambda *args, **kwargs: ("refreshable", "original")
        fake_google = types.ModuleType("google")
        fake_google.auth = fake_auth
        with tempfile.TemporaryDirectory() as tmp:
            sentinel = os.path.join(tmp, "no-credentials.json")
            with open(sentinel, "w", encoding="utf-8") as f:
                json.dump(credentials._PLACEHOLDER, f)
            env = {
                "GOOGLE_APPLICATION_CREDENTIALS": sentinel,
                "FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080",
                "GOOGLE_CLOUD_PROJECT": "demo-app",
            }
            modules = {"google": fake_google, "google.auth": fake_auth, "google.auth.credentials": fake_creds}
            with mock.patch.dict(sys.modules, modules), mock.patch.dict(os.environ, env, clear=True):
                self.assertTrue(credentials.install_from_environment(os.environ))
                creds, project = fake_auth.default()
                self.assertIsInstance(creds, _FakeAnonymousCredentials)
                self.assertEqual(project, "demo-app")
                # Credentials the function's own code selects later are its own choice.
                os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = "/tmp/own.json"
                self.assertEqual(fake_auth.default(), ("refreshable", "original"))


if __name__ == "__main__":
    unittest.main()
