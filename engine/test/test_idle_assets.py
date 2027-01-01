"""Verify zlib-compressed CLI assets match repository specs and fail cleanly on corruption."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

repo = Path(__file__).resolve().parents[2]
cli = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    schema_out = subprocess.check_output([cli, "config", "schema"], cwd=tmp)
    assert json.loads(schema_out) == json.loads((repo / "spec/config/fireemu.schema.json").read_text(encoding="utf-8"))
    caps_out = json.loads(subprocess.check_output([cli, "capabilities"], cwd=tmp))
    spec_caps = json.loads((repo / "spec/capabilities.json").read_text(encoding="utf-8"))
    assert len(caps_out["capabilities"]) == len(spec_caps)
    for ext, config in [("json", '{"schemaVersion":1}'), ("toml", "schemaVersion = 1")]:
        root = Path(tmp) / ext
        root.mkdir()
        (root / ("fireemu." + ext)).write_text(config + "\n")
        subprocess.run([cli, "init", "--reference"], cwd=root, check=True)
        data = next(root.glob("fireemu.reference.*")).read_text(encoding="utf-8")
        assert "schemaVersion" in data and len(data) > 1000, ext
        again = subprocess.run([cli, "init", "--reference"], cwd=root, capture_output=True)
        assert again.returncode == 1 and b"created " not in again.stdout, ext

# Optional second binary built with a bad zlib checksum in each embedded CLI asset.
if len(sys.argv) > 2:
    damaged = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        for args in (["config", "schema"], ["capabilities"], ["init", "--reference", "--profile", "strict"]):
            run = subprocess.run([damaged, *args], cwd=tmp, capture_output=True)
            assert run.returncode == 1 and not run.stdout, args
        assert b"cannot decompress" in run.stderr
        assert not list(Path(tmp).glob("fireemu*"))
