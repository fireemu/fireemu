"""Generate stable input IDs and hex bytes for toml_raw_dump."""
from pathlib import Path
from tempfile import TemporaryDirectory

from compare_toml import CASES, SUITE
import toml_mutate


def emit(group, root):
    for path in sorted(root.rglob("*.toml")):
        data = path.read_bytes()
        for variant, prefix in (("raw", b""), ("schema", b"schemaVersion = 1\n")):
            print(f"{group}/{path.relative_to(root)}/{variant}\t{(prefix + data).hex()}")


if __name__ == "__main__":
    emit("suite", Path(SUITE))
    emit("cases", Path(CASES))
    with TemporaryDirectory() as temp:
        toml_mutate.main(1, 20000, temp)
        emit("mutants", Path(temp))
