import json
import unittest
import urllib.request
from unittest.mock import Mock, patch

from fireemu_testing import TestWorld as World, create_test_world
try:
    from .test_world import DEFAULT_BINARY
except ImportError:
    from test_world import DEFAULT_BINARY


class CloneTests(unittest.TestCase):
    def test_protocol(self):
        parent = Mock(project_id="demo", _disposed=False, _cwd=None, _request_timeout_s=10)
        parent.control.return_value = {
            "id": "a/b", "controlToken": "child",
            "endpoints": {"control": "localhost:1234", "auth": "localhost:4567"},
        }
        with patch("fireemu_testing._CONTROL_OPENER.open") as send:
            send.return_value.__enter__.return_value.read.return_value = b"{}"
            with World.clone(parent, functions="none", name="suite") as child:
                parent.control.assert_called_once_with("POST", "/v1/worlds", {"functions": "none", "name": "suite"})
                self.assertEqual(child.endpoints["auth"].port, 4567)
                child.clock_advance(10)
                req = send.call_args.args[0]
                self.assertEqual(req.full_url, "http://localhost:1234/v1/sessions/default/clock:advance")
                self.assertEqual(req.headers["Authorization"], "Bearer child")
            parent.control.assert_called_with("DELETE", "/v1/worlds/a%2Fb")
            child.close()
            self.assertEqual(parent.control.call_count, 2)
            parent.control.assert_called_with("DELETE", "/v1/worlds/a%2Fb")
            with self.assertRaises(RuntimeError):
                child.clock.get()

    def test_close_after_parent_exit_or_failed_delete(self):
        for parent_closed in (True, False):
            with self.subTest(parent_closed=parent_closed):
                parent = Mock(project_id="demo", _disposed=False, _cwd=None, _request_timeout_s=10)
                parent.control.return_value = {
                    "id": "w1", "controlToken": "child", "endpoints": {"control": "localhost:1234"},
                }
                with patch.object(World, "_capture_baseline"):
                    child = World.clone(parent)
                parent.control.reset_mock()
                parent._disposed = parent_closed
                if parent_closed:
                    child.close()
                    parent.control.assert_not_called()
                else:
                    parent.control.side_effect = [RuntimeError("busy"), None]
                    with self.assertRaisesRegex(RuntimeError, "busy"):
                        child.close()
                    child.close()
                    self.assertEqual(parent.control.call_count, 2)

    def test_parent_exits_during_delete(self):
        parent = Mock(project_id="demo", _disposed=False, _cwd=None, _request_timeout_s=10)
        parent.control.return_value = {
            "id": "w1", "controlToken": "child", "endpoints": {"control": "localhost:1234"},
        }
        with patch.object(World, "_capture_baseline"):
            child = World.clone(parent)

        def exit_during_delete(method, path):
            parent._disposed = True
            raise ConnectionError("parent exited")

        parent.control.side_effect = exit_during_delete
        child.dispose()
        self.assertTrue(child._disposed)
        child.dispose()
        self.assertEqual(parent.control.call_count, 2)

    def test_cleanup_preserves_initialization_error(self):
        parent = Mock()
        parent.control.side_effect = [{"id": "w1"}, ConnectionError("cleanup")]
        with self.assertRaisesRegex(RuntimeError, "descriptor"):
            World.clone(parent)
        parent.control.assert_called_with("DELETE", "/v1/worlds/w1")

    def test_invalid_descriptor(self):
        parent = Mock()
        parent.control.return_value = {}
        with self.assertRaisesRegex(RuntimeError, "descriptor"):
            World.clone(parent)
        parent.control.assert_called_once_with("POST", "/v1/worlds", {})

    @unittest.skipUnless(DEFAULT_BINARY and DEFAULT_BINARY.is_file(), "requires fireemu")
    def test_isolated_database(self):
        def value(world, data=None):
            url = world.endpoints["database"].url + "/seed.json?ns=" + world.project_id + "-default-rtdb"
            req = urllib.request.Request(url, data, {"Authorization": "Bearer owner"}, method="PUT" if data else "GET")
            with urllib.request.urlopen(req, timeout=5) as response:
                return json.load(response)

        with create_test_world(binary_path=DEFAULT_BINARY, services=("database",)) as parent:
            value(parent, b"1")
            with parent.clone() as child:
                self.assertEqual(child.sdk_config["projectId"], parent.project_id)
                self.assertEqual(value(child), 1)
                value(child, b"2")
                cp = child.checkpoint()
                self.assertEqual(value(child), 2)
                self.assertEqual(value(parent), 1)
                child.reset_state()
                self.assertEqual(value(child), 1)
                child.restore(cp)
                child.await_idle()
                self.assertEqual(value(child), 2)
            self.assertEqual(parent.control("GET", "/v1/worlds")["worlds"], [])
            self.assertEqual(value(parent), 1)
