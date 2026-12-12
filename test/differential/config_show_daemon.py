"""Compare the port values and origins that the CLI can apply at startup."""

import csv
import json
import pathlib
import subprocess
import sys
import tempfile


PRODUCTS = ("storage", "database", "pubsub", "tasks")
PORTS = {"zero": 0, "fixed": 9274, "max": 65535}


def show(binary, config):
    result = subprocess.run([binary, "config", "show", "--config", config, "--json"],
                            text=True, capture_output=True, timeout=10, check=True)
    rows = json.loads(result.stdout)
    by_key = {row["key"]: row for row in rows}
    assert len(rows) == len(by_key), config
    return by_key


def write_case(root, row):
    product, base, overlay = row["Service"], row["Base"], row["Overlay"]
    doc = {"schemaVersion": 1, "profile": "emulator" if row["Profile"] == "emulator" else "strict"}
    if row["Profile"] == "exact":
        doc["productionExact"] = True
    if overlay != "none":
        doc["firebaseJson"] = "firebase.json"
        emulators = {}
        if overlay == "host":
            emulators[product] = {"host": "localhost"}
        elif overlay != "empty":
            port = PORTS[base] if overlay == "same" else 9285 if overlay == "fixed" else PORTS[overlay]
            emulators[product] = {"port": port}
        (root / "firebase.json").write_text(json.dumps({"emulators": emulators}))
    daemon = {} if base == "absent" else {product + "Port": PORTS[base]}
    path = root / ("fireemu." + row["Format"])
    if row["Format"] == "toml":
        lines = [f"{k} = {json.dumps(v)}" for k, v in doc.items()]
        if daemon:
            lines += ["[daemon]", *(f"{k} = {v}" for k, v in daemon.items())]
        path.write_text("\n".join(lines) + "\n")
    else:
        path.write_text(json.dumps({**doc, "daemon": daemon}))
    return path


def main(native, reference):
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/daemon-config-rows.tsv"
    with table.open() as source:
        cases = list(csv.DictReader(source, delimiter="\t"))
    errors = []
    with tempfile.TemporaryDirectory(prefix='ports "quoted" ') as folder:
        for case in cases:
            path = write_case(pathlib.Path(folder), case)
            expected, actual = show(reference, path), show(native, path)
            for product in PRODUCTS:
                key = "daemon." + product + "Port"
                # Native Storage shares a listener until a dedicated port is requested.
                if product == "storage" and expected[key]["source"] == "default":
                    assert key not in actual, (case, actual[key])
                    continue
                if actual.get(key) != expected[key] or type(actual[key]["value"]) is not int:
                    errors.append((case, key, expected[key], actual.get(key)))
        project = pathlib.Path(folder) / "firebase.json"
        config = pathlib.Path(folder) / "fireemu.json"
        doc = {"schemaVersion": 1, "firebaseJson": project.name, "daemon": {k + "Port": 0 for k in PRODUCTS}}
        config.write_text(json.dumps(doc))
        project.write_text(json.dumps({"functions": {"source": "worker"},
                                       "emulators": {k: {"port": i + 8900} for i, k in enumerate(PRODUCTS)}}))
        expected, actual = show(reference, config), show(native, config)
        for key in ["functions.source", *(f"daemon.{p}Port" for p in PRODUCTS)]:
            if actual.get(key) != expected[key]:
                errors.append(("combined", key, expected[key], actual.get(key)))
        for name in PRODUCTS:
            project.write_text(json.dumps({"emulators": {name: {"port": 65536}}}))
            for binary in (reference, native):
                result = subprocess.run([binary, "config", "show", "--config", config, "--json"],
                                        capture_output=True, timeout=10)
                assert result.returncode > 0 and not result.stdout, (binary, name, result)
    assert not errors, (len(errors), errors[:2])
    print(f"{len(cases)} daemon port cases match, including Firebase origins and shadowed values")


if __name__ == "__main__":
    main(*sys.argv[1:])
