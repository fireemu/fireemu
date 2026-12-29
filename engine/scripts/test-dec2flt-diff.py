"""Exercise the comparison protocol independently of the Rust oracle."""
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
row = b"0000000000000000 00000000 0\n"
for data, count, valid in [(row, 1, True), (row * 2, 2, True), (b"", 0, False), (b"", 1, False),
                           (row, 2, False), (row * 2, 1, False), (row[:-1], 1, False),
                           (row + b"x", 1, False), (row, "1x", False), (row, 0, False)]:
    result = subprocess.run([binary, "check", "--expected", str(count)], input=data, capture_output=True)
    assert result.returncode == (0 if valid else 2), (count, data, result)
with open("/dev/null", "wb") as unreadable:
    result = subprocess.run([binary, "check", "--expected", "1"], stdin=unreadable, capture_output=True)
    assert result.returncode == 2 and b"read error" in result.stderr, result

# Both upstream stages can emit the full expected output and then exit unsuccessfully.
script = Path(__file__).with_name("dec2flt-diff.sh").read_text()
compare = script[script.index("compare() {"):script.index('compare "$count"')]
with tempfile.TemporaryDirectory() as tmp:
    (Path(tmp) / "diff").symlink_to(binary)
    for producer, oracle in [(0, 0), (1, 0), (0, 1)]:
        code = f"""set -eu
out=$1
tmp=$1
oracle=oracle_stage
produce() {{ echo '0000000000000000 00000000 0'; return {producer}; }}
oracle_stage() {{ cat; return {oracle}; }}
{compare}
compare 1 produce
"""
        result = subprocess.run(["sh", "-c", code, "test", tmp], capture_output=True)
        assert result.returncode == (producer or oracle), result
