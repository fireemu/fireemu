"""A bad zlib checksum must not expose a partially inflated TZif buffer."""
import ctypes as c
import os
from pathlib import Path
import re
import subprocess
import tempfile
import sys

root = Path(__file__).resolve().parents[1]
original = (root / "native/functions/femu_tzdb_bundle.c").read_text()
damaged, count = re.subn(r"(tzdb_z\[\] = \{[^}]*[, ])(\d+)(,\n\};)",
                         lambda m: m[1] + str(int(m[2]) ^ 1) + m[3], original)
assert count == 1
with tempfile.TemporaryDirectory() as tmp:
    for name, text in (("good", original), ("bad", damaged)):
        src = Path(tmp) / (name + ".c")
        lib = src.with_suffix(".so")
        src.write_text(text)
        subprocess.run([os.environ.get("CC", "/usr/bin/clang" if sys.platform == "darwin" else "cc"), "-std=c11", "-shared", "-fPIC",
                        "-Inative/runtime", "-Inative/io", "-Inative/functions", "-Inative/services",
                        src, "-pthread", "-lz", "-o", lib], cwd=root, check=True)
        lookup = c.CDLL(str(lib)).femu_tzdb_lookup
        lookup.argtypes = [c.c_char_p, c.POINTER(c.c_void_p), c.POINTER(c.c_size_t)]
        lookup.restype = c.c_bool
        addresses = []
        for _ in range(2):
            ptr, size = c.c_void_p(), c.c_size_t(123)
            ok = lookup(b"Asia/Tokyo", c.byref(ptr), c.byref(size))
            if name == "bad":
                assert not ok and ptr.value is None and size.value == 123
            else:
                assert ok and size.value > 44 and c.string_at(ptr, 4) == b"TZif"
                addresses.append(ptr.value)
        if addresses:
            assert addresses[0] == addresses[1]
