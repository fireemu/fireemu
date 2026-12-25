"""Compare Auth artifact sidecars and effective tenant status across CLI profiles."""

import argparse
import csv
import json
from pathlib import Path
import shutil
import tempfile

from cli_auth_effective_settings import projected
from cli_auth_file_roundtrip import ROOT, artifact, running, write_config

SIDECAR = "auth_export/fireemu-auth-settings.json"


def profile(path, mode):
    write_config(path, "emulator" if mode == "Emulator" else "strict")
    if mode == "Exact":
        data = json.loads(path.read_text()) | {"productionExact": True}
        path.write_text(json.dumps(data))


def initial(root, mode, binary, reference, portctl):
    config, output = root / "fireemu.json", root / mode
    profile(config, mode)
    with running(binary, reference, config, ["--export-on-exit", str(output)], portctl) as address:
        settings = projected(address)
    return output, settings, artifact(output)


def roundtrip(folder, case, source, binary, reference, portctl):
    folder.mkdir()
    config, local, out = folder / "fireemu.json", folder / "source", folder / "published"
    shutil.copytree(source, local)
    profile(config, case["Destination"])
    expected_input = artifact(local)
    if case["Publication"] == "Replace":
        out = local
        flags = ["--import", str(local), "--export-on-exit"]
    else:
        flags = ["--import", str(local), "--export-on-exit", str(out)]
    with running(binary, reference, config, flags, portctl) as address:
        settings = projected(address)
        assert artifact(local) == expected_input
    if out != local:
        assert artifact(local) == expected_input
    saved = artifact(out)
    with running(binary, reference, config, ["--import", str(out)], portctl) as address:
        assert projected(address) == settings, case
    return settings, saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/cli-auth-exact-sidecar.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    engines = ((args.reference.resolve(), True), (args.native.resolve(), False))
    with tempfile.TemporaryDirectory(prefix="cli-auth-exact-sidecar-") as scratch:
        root = Path(scratch)
        seeds = {}
        for mode in ("Emulator", "Strict", "Exact"):
            samples = []
            for binary, reference in engines:
                engine = root / ("rust" if reference else "native")
                engine.mkdir(exist_ok=True)
                samples.append(initial(engine, mode, binary, reference, args.portctl))
            assert samples[0][1:] == samples[1][1:], (mode, [item[1:] for item in samples])
            assert (SIDECAR in samples[0][2]) == samples[0][1]["Tenants"]
            seeds[mode] = [s[0] for s in samples]
        for index, case in enumerate(cases, 1):
            origin = case["Origin"]
            # Import the other engine's artifact and compare both effective GET and emitted JSON.
            outputs = [roundtrip(root / f"case-{index}-{slot}", case, seeds[origin][1 - slot],
                                 *engine, args.portctl)
                       for slot, engine in enumerate(engines)]
            assert outputs[0] == outputs[1], (case, outputs)
            assert (SIDECAR in outputs[0][1]) == outputs[0][0]["Tenants"]
    print(f"Auth tenant sidecar matched in three initial profiles and {len(cases)} round-trip rows")


if __name__ == "__main__":
    main()
