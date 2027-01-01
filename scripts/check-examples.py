"""Check standalone starter files without installing their SDK dependencies."""
import json
from pathlib import Path
import re
import shlex

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        from pip._vendor import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1] / "examples"
STARTERS = {
    "vitest-firestore-rules": ["rules.test.mjs", "firestore.rules", "firestore.indexes.json"],
    "playwright-checkout": ["checkout.spec.mjs", "checkout.js", "firestore.rules"],
    "functions-idempotency": ["delivery.test.mjs", "functions/index.js", "functions/package.json"],
    "pytest-functions": ["test_clock.py", "functions/main.py", "functions/requirements.txt", "requirements.txt"],
    "migrate-existing-suite": ["suite.test.mjs"],
}


def check_file(folder, name):
    path = folder / name
    if not path.is_file() or folder.resolve() not in path.resolve().parents:
        raise ValueError(f"Missing or external file: {path}")
    return path.read_text(encoding="utf-8")


def check(folder):
    is_starter = folder.name in STARTERS
    config_path = folder / "fireemu.toml"
    firebase_path = folder / "firebase.json"
    if not is_starter and not (config_path.is_file() and firebase_path.is_file()):
        return False
    config = tomllib.loads(check_file(folder, "fireemu.toml"))
    firebase = json.loads(check_file(folder, "firebase.json"))
    if config.get("schemaVersion") != 1 or config.get("firebaseJson") != "firebase.json":
        raise ValueError(f"Invalid configuration link in {folder}")
    fs_entries = firebase.get("firestore", [])
    if isinstance(fs_entries, dict):
        fs_entries = [fs_entries]
    for entry in fs_entries:
        if not isinstance(entry, dict):
            continue
        for key in ("rules", "indexes"):
            if key in entry:
                data = check_file(folder, entry[key])
                if key == "indexes":
                    json.loads(data)
    fn_sources = []
    if "functions" in firebase:
        fn_entries = firebase["functions"]
        if isinstance(fn_entries, dict):
            fn_entries = [fn_entries]
        for entry in fn_entries:
            if not isinstance(entry, dict) or "source" not in entry:
                raise ValueError(f"Missing functions.source in {folder}")
            source = Path(entry["source"])
            fn_sources.append(source)
            if entry.get("runtime", "").startswith("python"):
                check_file(folder, source / "main.py")
                check_file(folder, source / "requirements.txt")
            else:
                package = json.loads(check_file(folder, source / "package.json"))
                check_file(folder, source / package.get("main", "index.js"))
    if is_starter:
        files = ["README.md", *STARTERS[folder.name]]
        if folder.name != "pytest-functions":
            files.append("package.json")
        scan_roots = [folder, *(folder / src for src in fn_sources)]
        for root_dir in scan_roots:
            if not root_dir.is_dir():
                continue
            for path in root_dir.rglob("*"):
                if any(part in {"node_modules", "venv", ".pytest_cache"} for part in path.parts):
                    continue
                if path.is_file() and path.suffix in {".js", ".mjs", ".cjs", ".ts", ".py"}:
                    files.append(str(path.relative_to(folder)))
        for name in sorted(set(files)):
            text = check_file(folder, name)
            if Path(name).name == "package.json":
                package = json.loads(text)
                for command in package.get("scripts", {}).values():
                    for arg in shlex.split(command):
                        if arg.endswith((".js", ".mjs", ".cjs", ".py")):
                            check_file(folder, Path(name).parent / arg)
            if "../../npm/" in text:
                raise ValueError(f"Private import in {folder / name}")
            for ref in re.findall(r"""['"](\.{1,2}/[^'"]+)['"]""", text):
                check_file(folder, Path(name).parent / ref)


if __name__ == "__main__":
    index = check_file(ROOT, "README.md")
    for link in re.findall(r"\]\(([^)]+)\)", index):
        if "://" not in link:
            check_file(ROOT, link.split("#")[0])
    folders = {ROOT / name for name in STARTERS}
    for pattern in ("*/fireemu.toml", "*/firebase.json"):
        folders.update(path.parent for path in ROOT.glob(pattern))
    checked = 0
    for folder in sorted(folders):
        if check(folder) is not False:
            checked += 1
    print(f"Checked {checked} example configurations")
