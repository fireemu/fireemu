#!/usr/bin/env python3
"""Fingerprint the supported TLC launcher, JVM and local TLA+ module closures."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import sys
import zipfile


# Unrecognized launchers may consult extra paths or run a different jar.
LAUNCHER = b'#!/usr/bin/env bash\nexec java -jar "$HOME/.agents/tools/issue-mece-agent/jars/tla2tools.jar" "$@"\n'
EXTERNAL_SETTINGS = (
    "TLA2TOOLS_EXE", "TLA2TOOLS_JAR", "TLA_LIBRARY", "TLA_LIBRARY_PATH",
    "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH",
    "DYLD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH", "LD_PRELOAD",
    "BASH_ENV", "ENV",
)
TOKEN = re.compile(r'\\\*|\(\*|\*\)|"|[A-Za-z_][A-Za-z_0-9]*|\S')
COMMENT = re.compile(r"\(\*|\*\)")
STRING = re.compile(r'"(?:[^"\\\r\n]|\\.)*"')
HEX = re.compile(r"[0-9a-f]{64}\Z")
RELATIVE_JAR = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_.-]*\.jar\Z")
RECEIPT = re.compile(r"[A-Za-z_][A-Za-z_0-9.]*@[0-9a-f]{64}\.ok\Z")
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")


def fields(*items):
    result = hashlib.sha256()
    for item in items:
        result.update(len(item).to_bytes(8, "big"))
        result.update(item)
    return result


def file_hash(path):
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(data)
    return result.digest()


def references(text):
    tokens = []
    pos = 0
    while match := TOKEN.search(text, pos):
        token = match[0]
        pos = match.end()
        if token == r"\*":
            end = text.find("\n", pos)
            pos = len(text) if end == -1 else end + 1
        elif token == "(*":
            depth = 1
            while depth:
                comment = COMMENT.search(text, pos)
                if comment is None:
                    raise ValueError("unterminated TLA+ comment")
                pos = comment.end()
                depth += 1 if comment[0] == "(*" else -1
        elif token == '"':
            literal = STRING.match(text, match.start())
            if literal is None:
                raise ValueError("unterminated TLA+ string")
            pos = literal.end()
            tokens.append('""')
        else:
            tokens.append(token)
    imports = set()
    for index, token in enumerate(tokens):
        if token not in ("EXTENDS", "INSTANCE"):
            continue
        cursor = index + 1
        while True:
            if cursor >= len(tokens) or not IDENTIFIER.fullmatch(tokens[cursor]):
                raise ValueError("cannot resolve TLA+ module import")
            imports.add(tokens[cursor])
            cursor += 1
            if token == "INSTANCE" or cursor >= len(tokens) or tokens[cursor] != ",":
                break
            cursor += 1
    return sorted(imports)


def module_keys(models, standard):
    keys = {}

    def resolve(name, ancestors):
        if name in ancestors:
            raise ValueError("cyclic TLA+ modules")
        if name in keys:
            return keys[name]
        filename = f"{name}.tla"
        local = models / filename
        if Path(filename).is_file() or (name in standard and local.is_file()):
            raise ValueError("ambiguous TLC module source")
        if not local.is_file():
            if name in standard:
                return fields(b"standard", name.encode()).digest()
            raise ValueError("unknown TLC module source")
        source = local.read_bytes()
        key = fields(name.encode(), source, *(
            resolve(dependency, ancestors | {name}) for dependency in references(source.decode("utf-8"))
        )).digest()
        keys[name] = key
        return key

    for model in sorted(models.glob("*.tla")):
        try:
            resolve(model.stem, set())
        except (ValueError, OSError, UnicodeError):
            continue
    return keys


def java_key(scratch):
    selected = shutil.which("java")
    if selected is None:
        raise ValueError("missing Java")
    java = Path(selected).resolve()
    installed = java.parent.parent
    if java != installed / "bin/java" or not (installed / "lib/modules").is_file():
        raise ValueError("unknown JVM layout or launcher shim")
    runtime = scratch / "jdk"
    runtime.mkdir()
    for name in ("bin", "lib", "conf"):
        source = installed / name
        if source.is_symlink():
            raise ValueError("unknown JVM link layout")
        if source.is_dir():
            destination = runtime / name
            shutil.copytree(source, destination, symlinks=True)
            for directory, _, _ in os.walk(destination, followlinks=False):
                Path(directory).chmod(0o700)
    release = installed / "release"
    if release.is_symlink():
        raise ValueError("unknown JVM link layout")
    shutil.copyfile(release, runtime / "release")
    identity = runtime_identity(runtime)
    for member in identity:
        if member[-1] != "directory":
            path = Path(member[0])
            path.chmod(path.stat().st_mode & ~0o222)
    identity = runtime_identity(runtime)
    probe = scratch / "TlcProcessors.java"
    probe.write_text(
        "class TlcProcessors { public static void main(String[] args) {"
        "System.out.println(Runtime.getRuntime().availableProcessors()); } }\n"
    )
    java = runtime / "bin/java"
    observed = subprocess.run([str(java), "-XshowSettings:properties", str(probe)],
                              capture_output=True, text=True, check=True)
    home = re.search(r"^\s*java\.home = (.+)$", observed.stderr, re.MULTILINE)
    processors = int(observed.stdout)
    if home is None or Path(home[1]).resolve() != runtime or processors < 1 or identity != runtime_identity(runtime):
        raise ValueError("private Java runtime did not stay selected")
    return java, processors, identity


def runtime_identity(runtime):
    paths = [runtime, runtime / "release"]
    for directory in (runtime / "bin", runtime / "lib", runtime / "conf"):
        if directory.is_symlink():
            raise ValueError("unknown JVM link layout")
        if directory.is_dir():
            paths.append(directory)
            paths.extend(sorted(directory.rglob("*")))
    return [runtime_member(path) for path in paths]


def runtime_member(path):
    def metadata():
        info = path.lstat()
        return [info.st_mode, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

    before = metadata()
    if stat.S_ISDIR(before[0]):
        digest = "directory"
    elif stat.S_ISREG(before[0]):
        digest = file_hash(path).hex()
    else:
        raise ValueError("unknown JVM link layout")
    if before != metadata():
        raise ValueError("tool changed while reading")
    return [str(path), *before, digest]


def snapshot_jars(supplied, scratch):
    jars = {}
    standard = set()

    def copy(name, required=False):
        if name in jars:
            return
        original = supplied.parent / name
        snapshot = scratch / name
        try:
            shutil.copyfile(original, snapshot)
        except FileNotFoundError:
            if required:
                raise
            jars[name] = None
            return
        jars[name] = file_hash(snapshot).hex()
        with zipfile.ZipFile(snapshot) as archive:
            standard.update(
                Path(resource).stem for resource in archive.namelist()
                if resource.startswith("tla2sany/StandardModules/") and resource.endswith(".tla")
            )
            manifests = [name for name in archive.namelist() if name.upper() == "META-INF/MANIFEST.MF"]
            if not manifests:
                return
            if len(manifests) != 1:
                raise ValueError("ambiguous JAR manifest")
            manifest = archive.read(manifests[0])
        # Java folds continuation lines and only recognizes Class-Path in the main section.
        normalized = manifest.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        lines = re.sub(rb"\n ", b"", normalized).splitlines()
        for line in lines:
            if not line:
                break
            header, _, value = line.partition(b":")
            if header.lower() == b"class-path":
                for entry in value.split():
                    if not RELATIVE_JAR.fullmatch(entry):
                        raise ValueError("unknown JAR Class-Path")
                    copy(entry.decode("ascii"))

    copy(supplied.name, required=True)
    return jars, standard


def snapshot_jars_match(scratch, jars):
    for name, digest in jars.items():
        jar = scratch / name
        if digest is None:
            if jar.exists() or jar.is_symlink():
                return False
        elif digest != file_hash(jar).hex():
            return False
    return True


def harness_key():
    script = Path("scripts/verify-tla.sh").read_bytes()
    script, count = re.subn(rb"^# femu-registry-begin[^\n]*\n.*?^# femu-registry-end[^\n]*\n", b"",
                            script, flags=re.MULTILINE | re.DOTALL)
    if count != 1:
        raise ValueError("unknown TLC registry")
    return fields(script, file_hash(Path("scripts/verify-lib.sh")), file_hash(Path(__file__))).hexdigest()


def receipt_body(name, summary):
    checksum = fields(name.encode(), summary.encode()).hexdigest()
    return f"{summary}\n{checksum}\n"


def read_receipt(path):
    try:
        text = path.read_text()
    except (OSError, UnicodeError):
        return "-"
    summary = text.partition("\n")[0]
    if summary.startswith("tla-summary: ") and text == receipt_body(path.name, summary):
        return summary
    return "-"


def stage_key(scratch, cache, label, model, config, mode, requested, workers, expected, *extras):
    if not re.fullmatch(r"auto|[0-9]+", requested) or not re.fullmatch(r"[0-9]+", workers):
        return 1
    session = json.loads((scratch / "session.json").read_text())
    closure = (scratch / f"closure-{model}.sha256").read_text().strip()
    if not HEX.fullmatch(session["tool"]) or not HEX.fullmatch(closure):
        return 1
    source = scratch / "inputs"
    dependencies = []
    for additional in extras:
        path = Path(additional)
        if path.parent != Path("verification/tla"):
            return 1
        dependencies.extend((additional.encode(), file_hash(source / path)))
    digest = fields(*(part.encode() for part in (session["tool"], label, model, config, mode,
                                                  requested, workers, expected, closure)),
                    file_hash(source / config), *dependencies).hexdigest()
    name = f"{label}@{digest}.ok"
    if not RECEIPT.fullmatch(name):
        return 1
    print(name, read_receipt(cache / name), sep="\n")
    return 0


def publish(scratch, cache):
    staged = sorted((scratch / "receipts").glob("*.ok"))
    if not staged:
        return 0
    session = json.loads((scratch / "session.json").read_text())
    if (session["harness"] != harness_key()
            or session["runtime"] != runtime_identity(Path(session["runtime"][0][0]))
            or not snapshot_jars_match(scratch, session["jars"])):
        return 1
    for candidate in staged:
        summary = candidate.read_text().rstrip("\n")
        if not RECEIPT.fullmatch(candidate.name) or not summary.startswith("tla-summary: ") or "\n" in summary:
            continue
        with tempfile.NamedTemporaryFile(mode="w", dir=cache, prefix=".publish.", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(receipt_body(candidate.name, summary))
                stream.close()
                os.replace(temporary, cache / candidate.name)
            finally:
                temporary.unlink(missing_ok=True)
    return 0


def prepare(launcher, scratch):
    if any(os.environ.get(name) for name in EXTERNAL_SETTINGS) or launcher.read_bytes() != LAUNCHER:
        return 1
    supplied = Path.home() / ".agents/tools/issue-mece-agent/jars/tla2tools.jar"
    jars, standard = snapshot_jars(supplied, scratch)
    java, processors, identity = java_key(scratch)
    harness = harness_key()
    system = os.uname()
    digest = fields(b"femu-shared-tlc-v4", file_hash(launcher), harness.encode(),
                    os.fsencode(system.sysname), os.fsencode(system.release), os.fsencode(system.version),
                    os.fsencode(system.machine),
                    str(processors).encode(),
                    *(part.encode() for name, digest in sorted(jars.items()) for part in (name, digest or "missing")),
                    *(part.encode() for entry in identity
                      for part in (str(Path(entry[0]).relative_to(java.parent.parent)), entry[-1]))).hexdigest()
    models = Path("verification/tla")
    snapshot = scratch / "inputs" / models
    snapshot.mkdir(parents=True)
    for model in models.iterdir():
        if model.suffix in (".tla", ".cfg") and model.is_file():
            shutil.copyfile(model, snapshot / model.name)
    for name, key in module_keys(snapshot, standard).items():
        (scratch / f"closure-{name}.sha256").write_text(key.hex() + "\n")
    session = {"tool": digest, "harness": harness, "jars": jars, "runtime": identity}
    (scratch / "session.json").write_text(json.dumps(session))
    (scratch / "receipts").mkdir()
    print(java, processors, sep="\n")
    return 0


def expected_violation(expected):
    output = sys.stdin.read()
    diagnostic = re.compile(
        r"^@!@!@STARTMSG (2107|2110):1 @!@!@\n(.*?)^@!@!@ENDMSG \1 @!@!@$",
        re.MULTILINE | re.DOTALL,
    )
    frames = diagnostic.findall(output)
    if len(frames) != 1:
        return 1
    code, message = frames[0]
    first = message.partition("\n")[0]
    if code == "2110":
        return 0 if first == f"Invariant {expected} is violated." else 1
    return 0 if first == f"Invariant {expected} is violated by the initial state:" else 1


def main(args):
    if args[0] == "expect-violation":
        return expected_violation(args[1])
    if args[0] == "prepare":
        return prepare(Path(args[1]), Path(args[2]))
    if args[0] == "lookup":
        return stage_key(Path(args[1]), Path(args[2]), *args[3:])
    if args[0] == "publish":
        return publish(Path(args[1]), Path(args[2]))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile):
        sys.exit(1)
