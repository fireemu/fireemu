"""Standalone CLI regression tests without a Rust installation."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class InitHelp(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def cli(self, *args):
        binary = Path(__file__).resolve().parents[1] / "build/femu_cli"
        return subprocess.run([binary, *args], cwd=self.root, input=b"", capture_output=True, timeout=5)

    def test_reference_preflight(self):
        (self.root / "fireemu.reference.toml").write_bytes(b"keep")
        self.assertEqual(self.cli("init", "--reference").returncode, 1)
        self.assertFalse((self.root / "fireemu.toml").exists())

    def test_force_preserves_permissions(self):
        dest = self.root / "fireemu.toml"
        dest.touch(mode=0o600)
        self.assertEqual(self.cli("init", "--force").returncode, 0)
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        self.assertIn('profile = "strict"', dest.read_text())

    def test_help_has_no_side_effects(self):
        self.assertEqual(self.cli("init", "-h").returncode, 0)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.cli("help", "missing").returncode, 2)


if __name__ == "__main__":
    unittest.main()
