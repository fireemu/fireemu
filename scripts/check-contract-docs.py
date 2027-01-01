"""Check public compatibility references and the latest paired benchmark."""

import json
from pathlib import Path
import re
import sys

CONTRACT = "spec/compatibility/contract.json"
CAPABILITIES = "spec/capabilities.json"
LATEST = "site/src/data/benchmarks/latest.json"
WHY = "site/src/content/docs/getting-started/why-fireemu.mdx"
PERFORMANCE = "site/src/content/docs/compatibility/performance.md"


def reject_constant(token):
    raise ValueError(f"invalid JSON constant {token}")


def manifest(root, name):
    try:
        data = json.loads((root / name).read_text(encoding="utf-8"), parse_constant=reject_constant)
    except ValueError as exc:
        raise ValueError(f"{name}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise ValueError(f"{name}: expected a nonempty JSON object")
    for stale in ("crates/fireemu", "docs.local/"):
        if stale in json.dumps(data):
            raise ValueError(f"{name}: obsolete reference {stale}")
    return data


def references(value, field=None):
    if field == "integration":
        allowed = ("engine/test/suites/", "conformance/", "tools/sdk-smoke/",
                   "engine/tools/runner-python/tests/", "ui/e2e/")
        if not isinstance(value, list) or not value:
            raise ValueError(f"{CONTRACT}: expected integration test paths")
        for ref in value:
            if (not isinstance(ref, str) or not ref.startswith(allowed) or ".." in Path(ref).parts
                    or (ref.startswith("engine/test/") and not ref.endswith(".suite"))):
                raise ValueError(f"{CONTRACT}: invalid integration test path {ref!r}")
            yield ref.split("#")[0]
        return
    if isinstance(value, dict):
        for key, child in value.items():
            yield from references(child, key)
    elif isinstance(value, list):
        for child in value:
            yield from references(child, field)
    elif isinstance(value, str):
        if field in ("scopedDocuments", "path", "file") and "://" not in value:
            yield value.split("#")[0]
        # Ignore upstream URLs, API routes and conformance scenario IDs.
        prose = re.sub(r"https?://\S+", "", value)
        for ref in re.findall(r"(?<![\w./-])(?:README\.md|[\w.-]+/[\w./-]+\.\w+)", prose):
            # These paths identify source files inside the pinned firebase-tools package.
            if not ref.startswith(("firebase-tools/", "lib/emulator/", "emulator/auth/")):
                yield ref



def check(root):
    contract = manifest(root, CONTRACT)
    manifest(root, CAPABILITIES)
    for ref in sorted(set(references(contract))):
        path = root / ref
        if Path(ref).is_absolute() or not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError(f"{CONTRACT}: missing repository file {ref}")

    inventory = "docs/compatibility/README.md"
    if re.search(r"cargo\s+run\s+-p\s+compat-check\b", (root / inventory).read_text(encoding="utf-8")):
        raise ValueError(f"{inventory}: retired compat-check command")

    data = manifest(root, LATEST)
    version = data["fireemu"]["version"]
    profile = data["fireemu"]["profile"]
    commit = data["fireemu"]["commit"][:9]
    baseline = data["official"]["firebaseToolsVersion"]

    def require(name, prefix, *expected):
        lines = (root / name).read_text(encoding="utf-8").splitlines()
        line = next((line for line in lines if line.startswith(prefix)), "")
        for token in expected:
            if token not in line:
                raise ValueError(f"{name}: expected {token!r} in {prefix!r} row from {LATEST}")

    require("README.md", "The daemon cold-start benchmark", f"`{version}` vs `firebase-tools {baseline}`")
    require(WHY, "| Aspect |", f"(`firebase-tools` {baseline})")
    require(PERFORMANCE, "We benchmark", f"`{profile}` profile")
    require(PERFORMANCE, "**Latest published", f"Fireemu `{version}` (`{commit}`)",
            f"`{profile}` profile", f"`firebase-tools` `{baseline}`")
    require(PERFORMANCE, "| Metric |", f"Official emulator (`{baseline}`) | Fireemu (`{version}`, `{profile}`)")

    def medians(side):
        return tuple(f'{data["headline"][metric][side + "Median"]:,.2f} {unit}'
                     for metric, unit in (("startupMs", "ms"), ("idleMemoryMiB", "MiB")))

    start, idle = medians("fireemu")
    official_start, official_idle = medians("official")
    ratio = f'{data["headline"]["startupMs"]["ratioMedian"]:.2f}×'
    peak = data["headline"]["peakMemoryMiB"]
    peaks = f'| {peak["officialMedian"]:,.2f} MiB | {peak["fireemuMedian"]:,.2f} MiB |'
    sizes = f'| {data["official"]["jarBytes"] / 2**20:,.2f} MiB | {data["fireemu"]["binaryBytes"] / 2**20:,.2f} MiB |'
    require(WHY, "| Startup and idle", f"| {official_start} until SDK-ready, {official_idle} idle",
            f"| Fireemu `{version}` (`{commit}`, `{profile}`): {start} ({ratio} faster), {idle} idle")
    require(PERFORMANCE, "| Startup until SDK-ready", f"| {official_start} | {start} | {ratio} faster |")
    for name in (WHY, PERFORMANCE):
        require(name, "| Peak memory during trial", peaks)
        require(name, "| Binary size", sizes)
    require(PERFORMANCE, "| Idle memory", f"| {official_idle} | {idle} |")

    if (root / "tools/runner-python").exists():
        raise ValueError("tools/runner-python: legacy duplicated Python runner tree must not exist (use engine/tools/runner-python)")
    wf_dir = root / ".github/workflows"
    if wf_dir.is_dir():
        for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
            text = wf.read_text(encoding="utf-8")
            if re.search(r"(?<!engine/)tools/runner-python\b", text):
                raise ValueError(f"{wf.relative_to(root)}: stale tools/runner-python reference")


if __name__ == "__main__":
    try:
        check(Path(__file__).resolve().parents[1])
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(f"Contract documentation check failed: {exc}")
    print("Contract documentation checks passed.")
