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
    config = tomllib.loads(check_file(folder, "fireemu.toml"))
    firebase = json.loads(check_file(folder, "firebase.json"))
    if config.get("schemaVersion") != 1 or config.get("firebaseJson") != "firebase.json":
        raise ValueError(f"Invalid configuration link in {folder}")
    for key in ("rules", "indexes"):
        if key in firebase.get("firestore", {}):
            data = check_file(folder, firebase["firestore"][key])
            if key == "indexes":
                json.loads(data)
    if "functions" in firebase:
        source = Path(firebase["functions"]["source"])
        if firebase["functions"].get("runtime", "").startswith("python"):
            check_file(folder, source / "main.py")
            check_file(folder, source / "requirements.txt")
        else:
            package = json.loads(check_file(folder, source / "package.json"))
            check_file(folder, source / package.get("main", "index.js"))
    if folder.name in STARTERS:
        files = ["README.md", *STARTERS[folder.name]]
        if folder.name != "pytest-functions":
            files.append("package.json")
        for subdir in (folder, folder / "functions"):
            for path in subdir.glob("*"):
                if path.suffix in {".js", ".mjs", ".cjs", ".ts", ".py"}:
                    files.append(str(path.relative_to(folder)))
        for name in sorted(set(files)):
            text = check_file(folder, name)
            if name.endswith(".json"):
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
    for folder in sorted(folders):
        check(folder)
    print(f"Checked {len(folders)} example configurations")
