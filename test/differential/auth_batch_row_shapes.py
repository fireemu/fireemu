"""Compare the precedence and effects of Auth import row shape errors with Rust."""

import argparse
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, request, running


def trial(engine, reference, config):
    with running(engine, reference, config, ["--storage-port", "0"], None) as address:
        users = [{"localId": "first"}, {"localId": "missing-email", "mfaInfo": [None]},
                 {"localId": "bad-provider", "providerUserInfo": [None]}, {"localId": "last"}]
        status, response = request(address, ":batchCreate", {"users": users})
        assert status == 200, response
        return response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        profile(config, "Emulator")
        rust = trial(args.reference.resolve(), True, config)
        native = trial(args.native.resolve(), False, config)
        assert rust == native, (rust, native)


if __name__ == "__main__":
    main()
