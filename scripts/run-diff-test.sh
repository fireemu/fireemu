#!/bin/sh
# Run the Rust reference against the C CLI and corpus in the requesting checkout.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
# The Functions differential tests start both emulators with an empty HOME. Volta's node shim does not answer there
# (`node --version` hangs), so the runners never say hello. Resolve the real node with the caller's HOME and put its
# directory first, so every child process runs it directly.
if real_node=$(node -p process.execPath 2>/dev/null) && [ -x "$real_node" ]; then
  PATH="$(dirname "$real_node"):$PATH"
  export PATH
fi
mkdir -p "$root/build"
run_dir=$(mktemp -d "$root/build/diff-oracle-run.XXXXXXXX")
trap 'rm -f "$run_dir/oracle"; rmdir "$run_dir"' EXIT
default_rules_cache=$(
python3 - "$root" "$run_dir/oracle" <<'PYTHON'
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def cargo_config_paths(directory):
    # Cargo resolves paths relative to the config's directory. Equal copied
    # config text at different origins can therefore select different inputs.
    return tuple(
        path for ancestor in (directory, *directory.parents)
        for filename in ("config", "config.toml")
        if (path := ancestor / ".cargo" / filename).is_file()
    )


def enclosing_manifests(manifest):
    return tuple(path for ancestor in manifest.parent.parents
                 if (path := ancestor / "Cargo.toml").is_file())


def toolchain(directory):
    # Resolve toolchain overrides from the working directory of each build.
    # Compiler wrappers and path-bearing overrides are handled in isolation.
    try:
        return tuple(
            subprocess.check_output(command, cwd=directory, stderr=subprocess.DEVNULL)
            for command in (["cargo", "--version", "--verbose"], ["rustc", "--version", "--verbose"],
                            ["rustc", "--print", "sysroot"])
        )
    except (OSError, subprocess.CalledProcessError):
        return None


def has_path_sensitive_overrides():
    compiler = ("CC", "CXX", "AR", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS")
    rust = (
        "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_TARGET",
    )
    native = (*compiler, *(f"{prefix}_{key}" for prefix in ("HOST", "TARGET") for key in compiler),
              "PKG_CONFIG", "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR", "PKG_CONFIG_SYSROOT_DIR")
    prefixes = ("CARGO_TARGET_", *(f"{key}_" for key in compiler))
    return any(value and (key in rust or key in native or key.startswith(prefixes))
               for key, value in os.environ.items() if key != "CARGO_TARGET_DIR")


root = Path(sys.argv[1]).resolve()
git_dir = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                         capture_output=True, text=True)
origin = Path(git_dir.stdout.strip()).resolve().parent if git_dir.returncode == 0 else root
relative_manifest = Path("tools/diff-oracle/Cargo.toml")
local_manifest = root / relative_manifest
manifest = local_manifest
build_root = root
local_reference = (root.parent / "firebase-emulator").resolve()
canonical_reference = (origin.parent / "firebase-emulator").resolve()
has_local_reference = (local_reference / "crates").is_dir()
if os.environ.get("FEMU_REFERENCE_REPO"):
    manifest = Path(subprocess.check_output([sys.executable, "-B", root / "scripts/diff-oracle-manifest.py"], text=True).strip())
elif root != origin and (canonical_reference / "crates").is_dir():
    canonical_manifest = origin / relative_manifest
    same_source = subprocess.run(
        ["diff", "-rq", "-x", "target", str(local_manifest.parent), str(canonical_manifest.parent)],
        stdout=subprocess.DEVNULL
    ).returncode == 0
    if not has_local_reference:
        if not same_source:
            sys.exit("run-diff-test: the local oracle differs from the canonical oracle and needs its own Rust reference checkout")
        manifest = canonical_manifest
    if (same_source and (not has_local_reference or local_reference == canonical_reference)
            and enclosing_manifests(local_manifest) == enclosing_manifests(canonical_manifest)):
        stable_paths = (
            all(Path(part).is_absolute() for part in os.environ.get("PATH", "").split(os.pathsep))
            and all(not os.environ.get(name) or Path(os.environ[name]).is_absolute()
                    for name in ("CARGO_HOME", "RUSTUP_HOME"))
        )
        if (stable_paths and not has_path_sensitive_overrides()
                and cargo_config_paths(root) == cargo_config_paths(origin)):
            local_toolchain = toolchain(root)
            if local_toolchain is not None and local_toolchain == toolchain(origin):
                manifest = canonical_manifest
                build_root = origin
                print(f"[diff-oracle] using canonical Rust oracle: {manifest}", file=sys.stderr)

target = build_root / relative_manifest.parent / "target" / "differential-launcher"
target.mkdir(parents=True, exist_ok=True)
# Keep the target separate from other Cargo commands and serialize build/copy in this namespace.
with (target / "launcher.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    command = ["cargo", "build", "--release", "--manifest-path", str(manifest),
               "--target-dir", str(target), "--message-format=json-render-diagnostics"]
    executable = None
    with subprocess.Popen(command, cwd=build_root, stdout=subprocess.PIPE, text=True) as cargo:
        for line in cargo.stdout:
            record = json.loads(line)
            if record.get("target", {}).get("name") == "femu-diff-oracle" and record.get("executable"):
                executable = record["executable"]
        if cargo.wait() != 0:
            sys.exit(cargo.returncode)
    if executable is None:
        sys.exit("run-diff-test: Cargo did not report the differential oracle executable")
    # A subsequent Cargo build must not replace the binary whose digest the oracle checks.
    shutil.copy2(executable, sys.argv[2])

print(build_root / "build" / "rtdb-rules-reference")
PYTHON
)
FEMU_RTDB_RULES_CACHE_DIR=${FEMU_RTDB_RULES_CACHE_DIR-"$default_rules_cache"} \
  "$run_dir/oracle" diff "$root/build/femu_cli"
python3 verification/rtdb-rules/check_optional_concatenation.py "$root/build/femu_cli" --oracle "$run_dir/oracle"
python3 verification/rtdb-rules/check_finite_repeat.py "$root/build/femu_cli" --oracle "$run_dir/oracle"
