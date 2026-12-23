"""Unit tests of the bundled Python runner (tools/runner-python/fireemu_runner).

    python3 -B test/test_python_runner.py

The source supervision tests need only the standard library. The Auth trigger tests need `firebase-functions` 0.7.0 or later,
the first release with `on_user_created` and `on_user_deleted`, and are skipped without it.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "runner-python"))
os.environ.setdefault("GCLOUD_PROJECT", "demo-proj")

from fireemu_runner import reload  # noqa: E402

try:
    from firebase_functions import identity_fn, options

    AUTH_EVENTS = hasattr(identity_fn, "on_user_created")
except ImportError:
    AUTH_EVENTS = False


class Ignored(unittest.TestCase):
    """`functions.ignore` as firebase-tools' `createIgnoreMatcher` reads it: minimatch 3 with `matchBase` and `dot`."""

    def check(self, pattern, matching, others):
        for path in matching:
            self.assertTrue(reload.ignored(path, [pattern], "/src/fn"), f"{pattern} should cover {path}")
        for path in others:
            self.assertFalse(reload.ignored(path, [pattern], "/src/fn"), f"{pattern} should not cover {path}")

    def test_a_pattern_without_a_slash_names_the_last_segment(self):
        self.check("build", ["build", "a/build"], ["build.py", "build/a.py", "rebuild"])
        self.check("*.log", ["x.log", "a/b/x.log", ".log"], ["x.log.py", "log"])
        self.check("firebase-debug.*.log", ["firebase-debug.1.log"], ["firebase-debug.log"])
        self.check("?.py", ["a.py", "d/b.py"], ["ab.py"])

    def test_a_pattern_with_a_slash_is_anchored(self):
        self.check("deployment/*", ["deployment/a", "deployment/.env"], ["deployment", "x/deployment/a", "deployment/a/b"])
        self.check("a/*/c", ["a/b/c"], ["a/c", "a/b/b/c"])

    def test_globstars_cross_directories(self):
        self.check("**/dist/**", ["dist/a", "a/dist/b/c", "a/b/dist/.x"], ["dist", "a/dist", "distant/a"])
        self.check("deployment/**", ["deployment/a", "deployment/a/b"], ["deployment", "x/deployment/a"])
        self.check("a/**/z", ["a/z", "a/b/z", "a/b/c/z"], ["a", "z", "a/zz"])
        self.check("**/node", ["node", "a/node"], ["a/node/b"])

    def test_braces_and_classes(self):
        self.check("{dist,out}/*.js", ["dist/a.js", "out/b.js"], ["src/a.js", "dist/a/b.js"])
        self.check("v{1..3}", ["v1", "a/v3"], ["v4", "v"])
        self.check("[ab].py", ["a.py", "b.py"], ["c.py"])
        self.check("[!ab].py", ["c.py"], ["a.py"])

    def test_negation_covers_everything_else(self):
        self.check("!*.py", ["a.js", "dir"], ["a.py", "dir/a.py"])

    def test_an_absolute_pattern_names_the_path_on_disk(self):
        self.check("/src/fn/out/**", ["out/a"], ["other/a"])

    def test_comments_blank_entries_and_no_patterns(self):
        self.check("#build", [], ["#build", "build"])
        self.check("", [], ["a", "a/b"])
        self.assertFalse(reload.ignored("a", []))
        self.assertTrue(reload.ignored("a/x.pyc", ["b", "a/*.pyc"]))

    def test_a_capture_changes_only_with_covered_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.py").write_text("one")
            for name in ("deployment", "pkg/dist"):
                (root / name).mkdir(parents=True)
            patterns = ["deployment/*", "**/dist/**"]
            before = reload.capture(root, patterns=patterns)[0]
            (root / "deployment" / "out.json").write_text("x")
            (root / "pkg" / "dist" / "bundle.py").write_text("x")
            self.assertEqual(reload.capture(root, patterns=patterns)[0], before)
            (root / "pkg" / "helper.py").write_text("x")
            self.assertNotEqual(reload.capture(root, patterns=patterns)[0], before)


@unittest.skipUnless(AUTH_EVENTS, "needs firebase-functions 0.7.0")
class AuthEvents(unittest.TestCase):
    CREATED = "google.firebase.auth.user.v2.created"
    DELETED = "google.firebase.auth.user.v2.deleted"

    def trigger(self, function):
        from fireemu_runner import manifest

        # The endpoint as the SDK declares it, which is what the runner reads.
        event_trigger = function.__firebase_endpoint__.eventTrigger
        return manifest._event_trigger(event_trigger)

    def deliver(self, function, event):
        from fireemu_runner import dispatch

        dispatch._deliver("auth", function, event)

    def event(self, kind, user, **attributes):
        return {
            "specversion": "1.0", "id": "e1", "type": f"google.firebase.auth.user.v2.{kind}",
            "source": "//identitytoolkit.googleapis.com/projects/demo-proj", "subject": "users/u1",
            "time": "2026-01-02T03:04:05.678Z", "datacontenttype": "application/json",
            "data": {"oldValue" if kind == "deleted" else "value": user}, **attributes,
        }

    USER = {
        "uid": "u1", "email": "a@example.com", "emailVerified": True, "disabled": False, "customClaims": {"role": "x"},
        "metadata": {"createTime": "2026-01-02T03:04:05Z", "lastSignInTime": "2026-01-02T03:04:06Z"},
        "providerData": [{"uid": "a@example.com", "providerId": "password", "email": "a@example.com"}],
    }

    def test_the_manifest_keeps_a_tenant_filter(self):
        def handler(event):
            del event

        self.assertEqual(self.trigger(identity_fn.on_user_created()(handler)), {"type": "auth", "eventType": self.CREATED})
        self.assertEqual(self.trigger(identity_fn.on_user_deleted(tenant_id="acme-1")(handler)),
                         {"type": "auth", "eventType": self.DELETED, "tenantId": "acme-1"})
        self.assertEqual(self.trigger(identity_fn.on_user_created(tenant_id=options.IS_NOT_TENANT)(handler)),
                         {"type": "auth", "eventType": self.CREATED})

    def test_the_handler_gets_the_user(self):
        seen = []
        self.deliver(identity_fn.on_user_created()(seen.append), self.event("created", self.USER))
        self.deliver(identity_fn.on_user_deleted()(seen.append), self.event("deleted", self.USER, tenantid="acme-1"))
        self.assertEqual([event.type for event in seen], [self.CREATED, self.DELETED])
        self.assertEqual([event.tenant_id for event in seen], [None, "acme-1"])
        for event in seen:
            self.assertEqual((event.data.uid, event.data.email, event.subject), ("u1", "a@example.com", "users/u1"))
            self.assertEqual(event.data.provider_data[0].uid, "a@example.com")
            self.assertEqual(event.data.metadata.creation_time.isoformat(), "2026-01-02T03:04:05+00:00")
            self.assertEqual(event.data.custom_claims, {"role": "x"})

    def test_the_sdk_skips_tenant_users_for_is_not_tenant(self):
        seen = []
        function = identity_fn.on_user_created(tenant_id=options.IS_NOT_TENANT)(seen.append)
        self.deliver(function, self.event("created", self.USER, tenantid="acme-1"))
        self.assertEqual(seen, [])
        self.deliver(function, self.event("created", self.USER))
        self.assertEqual(len(seen), 1)


if __name__ == "__main__":
    unittest.main()
