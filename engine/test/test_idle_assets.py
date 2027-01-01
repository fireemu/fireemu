"""Compare the default build with the original uncompressed CLI output."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

cli = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    for args, digest in [
        (["config", "schema"], "466cb4d45a996727b7eb8c68158fcace985aceb6b3703346cc076035772fb41a"),
        (["capabilities"], "0e58f0537095f303736323e2ca67336b7803f732a3c0b47e6d19733a002c63be"),
    ]:
        out = subprocess.check_output([cli, *args], cwd=tmp)
        assert sha256(out).hexdigest() == digest, args
    for ext, config, digest in [
        ("json", '{"schemaVersion":1}', "3451af726dc8212df7567ee1debbbf9c312ba78deb08abc6f8195c498367ca1a"),
        ("toml", "schemaVersion = 1", "dbb4cf864d830d5d3f8eed74c70a4e40163e1a3b47a57682bdd6622cc882909d"),
    ]:
        root = Path(tmp) / ext
        root.mkdir()
        (root / ("fireemu." + ext)).write_text(config + "\n")
        subprocess.run([cli, "init", "--reference"], cwd=root, check=True)
        data = next(root.glob("fireemu.reference.*")).read_bytes()
        assert sha256(data).hexdigest() == digest, ext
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
