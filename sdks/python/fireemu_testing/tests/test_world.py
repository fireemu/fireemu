"""End-to-end tests for the Python fireemu_testing Test World wrapper."""

import os
import unittest
from pathlib import Path
from unittest.mock import patch

from fireemu_testing import create_test_world


def _test_binary(source: Path) -> Path | None:
    if override := os.environ.get("FIREEMU_TEST_BINARY"):
        return Path(override)
    for root in source.resolve().parents:
        if (root / "sdks/python/fireemu_testing/pyproject.toml").is_file() and (root / "Package.swift").is_file():
            return root / "engine/build/femu_cli"
    return None


class BinaryDiscoveryTests(unittest.TestCase):
    @patch.dict(os.environ)
    def test_standalone_binary_discovery(self):
        os.environ.pop("FIREEMU_TEST_BINARY", None)
        source = Path(Path(__file__).resolve().anchor) / "test_world.py"
        self.assertIsNone(_test_binary(source))
        os.environ["FIREEMU_TEST_BINARY"] = "custom/fireemu"
        self.assertEqual(_test_binary(source), Path("custom/fireemu"))


DEFAULT_BINARY = _test_binary(Path(__file__))
if os.environ.get("FIREEMU_REQUIRE_LIVE_TESTS") == "1" and not (DEFAULT_BINARY and DEFAULT_BINARY.is_file()):
    raise RuntimeError(f"Live tests require a built Fireemu binary, got {DEFAULT_BINARY}. Set FIREEMU_TEST_BINARY.")


@unittest.skipUnless(DEFAULT_BINARY is not None and DEFAULT_BINARY.is_file(), "requires built fireemu binary")
class PythonTestWorldTests(unittest.TestCase):
    def test_assertion_access(self):
        with create_test_world(binary_path=DEFAULT_BINARY, services=("firestore",), extra_args=("--firestore-assertion-port",)) as world:
            with world.clone() as clone:
                for current in (world, clone):
                    self.assertEqual(current.assert_address.host, "127.0.0.1")
                    self.assertGreater(current.assert_address.port, 0)
                    self.assertNotIn(current.assert_address, current.endpoints.values())
                    token = current.assert_headers["x-fireemu-assertion-token"]
                    self.assertRegex(token, r"^[a-f0-9]{64}$")
                    self.assertNotIn(token, current.environment.values())
                    self.assertEqual(current.assertion_metadata, (("x-fireemu-assertion-token", token),))
                self.assertNotEqual(world.assert_headers, clone.assert_headers)
                self.assertNotEqual(world.assert_address, clone.assert_address)
        with create_test_world(binary_path=DEFAULT_BINARY, services=("auth",)) as world:
            self.assertIsNone(world.assert_address)
            self.assertIsNone(world.assert_headers)
            self.assertIsNone(world.assertion_metadata)

    def test_state_rewind_checkpoints_and_clock(self):
        with create_test_world(
            binary_path=DEFAULT_BINARY,
            services=("firestore", "pubsub", "appcheck"),
        ) as world:
            self.assertIn("firestore", world.endpoints)
            self.assertIn("appcheck", world.endpoints)
            world.control("POST", "/v1/sessions/default/clock:freeze", {})
            world.clock.set("2026-06-01T00:00:00Z", allow_backwards=True)
            base_cp = world.checkpoint("base")
            base_clock = world.clock.get()["clock"]["clock"]

            world.clock.advance(15_000)
            cp = world.checkpoint()
            cp_clock = world.clock.get()["clock"]["clock"]
            self.assertNotEqual(cp_clock, base_clock)

            world.clock.advance(30_000)
            world.restore(cp)
            self.assertEqual(world.clock.get()["clock"]["clock"], cp_clock)

            world.delete_checkpoint(cp)
            world.restore(base_cp)
            self.assertEqual(world.clock.get()["clock"]["clock"], base_clock)
            world.reset_state()

    def test_a_discovered_config_keeps_its_clock(self):
        import tempfile

        for toml, start in (
            (None, "2026-01-01T00:00:00"),
            ('schemaVersion = 1\n\n[daemon]\nclockStart = "2030-06-01T00:00:00Z"\n', "2030-06-01T00:00:00"),
        ):
            with self.subTest(toml=toml), tempfile.TemporaryDirectory() as tmpdir:
                if toml is not None:
                    (Path(tmpdir) / "fireemu.toml").write_text(toml, encoding="utf-8")
                with create_test_world(binary_path=DEFAULT_BINARY, services=("firestore",), cwd=tmpdir) as world:
                    self.assertTrue(world.clock.get()["clock"]["clock"].startswith(start))


if __name__ == "__main__":
    unittest.main()
