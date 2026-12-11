#!/usr/bin/env python3
"""Fingerprint the supported TLC launcher, JVM and local TLA+ module closures."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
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
    java = shutil.which("java")
    if java is None:
        raise ValueError("missing Java")
    probe = scratch / "TlcProcessors.java"
    probe.write_text(
        "class TlcProcessors { public static void main(String[] args) {"
        "System.out.println(Runtime.getRuntime().availableProcessors()); } }\n"
    )
    observed = subprocess.run([java, "-XshowSettings:properties", str(probe)],
                              capture_output=True, text=True, check=True)
    home = re.search(r"^\s*java\.home = (.+)$", observed.stderr, re.MULTILINE)
    processors = int(observed.stdout)
    if home is None or processors < 1:
        raise ValueError("unknown Java runtime")
    runtime = Path(home[1]).resolve()
    vm = sorted((runtime / "lib/server").glob("libjvm.*"))
    if not vm:
        raise ValueError("unknown JVM layout")
    files = [Path(java), runtime / "bin/java", runtime / "release", runtime / "lib/modules", *vm]
    digest = fields(os.fsencode(runtime), str(processors).encode(), *map(file_hash, files)).digest()
    return java, digest


def main(launcher, scratch):
    if any(os.environ.get(name) for name in EXTERNAL_SETTINGS) or launcher.read_bytes() != LAUNCHER:
        return 1
    jar = Path.home() / ".agents/tools/issue-mece-agent/jars/tla2tools.jar"
    toolkit = file_hash(jar)
    with zipfile.ZipFile(jar) as archive:
        standard = {
            Path(resource).stem for resource in archive.namelist()
            if resource.startswith("tla2sany/StandardModules/") and resource.endswith(".tla")
        }
    java, runtime = java_key(scratch)
    (scratch / "java.path").write_text(os.path.abspath(java) + "\n")
    (scratch / "jar.path").write_text(str(jar) + "\n")
    digest = fields(b"femu-shared-tlc-v1", file_hash(launcher), toolkit,
                    runtime, file_hash(Path(__file__))).hexdigest()
    keys = module_keys(Path("verification/tla"), standard)
    for name, key in keys.items():
        (scratch / f"closure-{name}.sha256").write_text(key.hex() + "\n")
    print(digest)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile):
        sys.exit(1)
