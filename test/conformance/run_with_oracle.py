"""Run a comparison with the executable produced by this Cargo invocation."""
import argparse
import json
import os
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--http-sig", action="store_true")
    mode.add_argument("--grpc", action="store_true")
    mode.add_argument("--diff", choices=("debug", "release"))
    parser.add_argument("target_dir")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    name = "http-sig-oracle" if args.http_sig else "conformance-oracle"
    if args.grpc:
        name = "grpc-oracle"
    if args.diff:
        name = "femu-diff-oracle"
        manifest = subprocess.check_output([sys.executable, "-B", "scripts/diff-oracle-manifest.py"], text=True).strip()
    else:
        manifest = f"tools/{name}/Cargo.toml"
    command = args.command
    build = ["cargo", "build", "--locked", "--quiet", "--target-dir", args.target_dir,
             "--manifest-path", manifest, "--message-format=json-render-diagnostics"]
    if name == "conformance-oracle" or args.diff == "release":
        build.append("--release")
    if args.diff or args.grpc:
        os.environ.setdefault("CARGO_BUILD_JOBS", "4")
    result = subprocess.run(build, stdout=subprocess.PIPE, check=True)
    paths = set()
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if (event.get("reason") == "compiler-artifact" and event["target"]["name"] == name
                and "bin" in event["target"]["kind"] and event.get("executable")):
            paths.add(event["executable"])
    if len(paths) != 1 or not os.access(next(iter(paths)), os.X_OK):
        sys.exit(f"Expected exactly one executable {name} artifact from Cargo")
    if command:
        if args.diff or args.grpc:
            command[command.index("@oracle@")] = paths.pop()
        else:
            os.environ["FEMU_HTTP_SIG_ORACLE" if args.http_sig else "FEMU_CONFORMANCE_ORACLE"] = paths.pop()
        os.execvp(command[0], command)


if __name__ == "__main__":
    main()
