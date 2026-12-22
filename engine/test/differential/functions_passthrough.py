"""Check strict worker environment isolation and configuration reporting."""

import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from config_show_functions import RUNNER, config_row, http_function, start_runner

cli = Path(sys.argv[1]).resolve()
override = "FIREEMU_FN_PASSTHROUGH_ENV"
key = "functions.passthroughEnv"
cases = Path(__file__).resolve().parents[2] / "verification/pict/env.tsv"
with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, MY_FLAG="host", OTHER_FLAG="other", OMIT_FLAG="hidden"):
    root = Path(tmp)
    source = root / "codebase"
    source.mkdir()
    (source / "runner.py").write_text("""import os
import json
from pathlib import Path
secrets = json.loads(os.getenv("FIREEMU_LOCAL_SECRETS_JSON", "{}"))
Path("env.json").write_text(json.dumps([os.getenv("MY_FLAG"), os.getenv("OTHER_FLAG"), os.getenv("OMIT_FLAG"), secrets.get("MY_FLAG")]))
""" + RUNNER)
    (source / "discovery.json").write_text(json.dumps({"functions": [http_function("visible")]}))
    settings = root / "settings.json"
    for case in csv.DictReader(cases.read_text().splitlines(), delimiter="\t"):
        os.environ.pop(override, None)
        expected = ["MY_FLAG"]
        if case["Override"] != "absent":
            expected = ["MY_FLAG", "OTHER_FLAG"] if case["Override"] == "list" else []
            os.environ[override] = ",".join(expected)
        for file in (".env", ".secret.local"):
            (source / file).unlink(missing_ok=True)
        value = "host" if expected else None
        if case["File"] != "missing":
            value = "dotenv"
            (source / ".env").write_text("MY_FLAG=dotenv\n")
        if case["File"] == "secret":
            value = None
            (source / ".secret.local").write_text("MY_FLAG=secret\n")
        options = {"source": "codebase", "runner": [sys.executable, "runner.py"], "passthroughEnv": ["MY_FLAG"]}
        settings.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "functions": options}))
        if case["Format"] == "toml":
            path = root / "fireemu.toml"
            path.write_text('schemaVersion = 1\n[functions]\npassthroughEnv = ["MY_FLAG"]\n')
            rows = json.loads(subprocess.check_output([cli, "config", "show", "--config", path, "--json"], cwd=root))
            assert next(row["value"] for row in rows if row["key"] == key) == expected
        assert config_row(cli, root, key)["value"] == expected
        start_runner(cli, root, False)
        log = (root / "startup.log").read_text()
        assert "is not implemented by femu_cli" not in log, log
        assert log.count("note: strict profile does not inherit") == int(not expected), log
        observed = json.loads((source / "env.json").read_text())
        assert observed == [value, "other" if "OTHER_FLAG" in expected else None, None, "secret" if case["File"] == "secret" else None], (case, observed)
    for invalid in ("BAD-NAME", "1FLAG", "GOOGLE_APPLICATION_CREDENTIALS", "FIREBASE_CONFIG", "CLOUDSDK_CONFIG",
                    "FIREEMU_INTERNAL", "DB_EMULATOR_HOST", "FUNCTIONS_EMULATOR", "FLAG,"):
        for use_env in (False, True):
            os.environ.pop(override, None)
            if use_env:
                os.environ[override] = invalid
            options["passthroughEnv"] = [] if use_env else [invalid]
            settings.write_text(json.dumps({"schemaVersion": 1, "functions": options}))
            result = subprocess.run([cli, "config", "show", "--config", settings], cwd=root, capture_output=True)
            assert result.returncode and b"invalid or reserved" in result.stderr, (invalid, result.stderr)
