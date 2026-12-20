#!/usr/bin/env python3
"""Verify prove-kernel.py selection against the real scripts/verify-pal.sh registry (without running F*)."""

from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "scripts/verify-pal.sh"
BEGIN, END = "# femu-registry-begin", "# femu-registry-end"


def select(tmp, *args, stamps=""):
    (tmp / "stamps.all").write_text(stamps)
    result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/prove-kernel.py"), "select", str(LAUNCHER),
                             str(tmp / "copy.sh"), str(tmp / "stamps.all"), str(tmp / "stamps"), *args],
                            cwd=ROOT, capture_output=True, text=True, check=False)
    rows = [line.split("\t") for line in result.stdout.splitlines()]
    return result, {row[1]: row[0] for row in rows}


def outside(text):
    return text[:text.index("\n", text.index(BEGIN)) + 1] + text[text.index(END):]


def main():
    original = LAUNCHER.read_text()
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        # femu_auth_scan.h includes femu_svc_ascii.h and femu_svc_decimal.h; those two become dependencies, unrelated kernels do not.
        result, chosen = select(tmp, "femu_auth_scan", stamps="femu_auth_scan@aa.ok\nfemu_svc_ascii@bb.ok\nother@cc.ok\n")
        assert result.returncode == 0, result.stderr
        assert chosen["femu_auth_scan"] == "target", chosen
        assert chosen.get("femu_svc_ascii") == "dependency", chosen
        assert chosen.get("femu_svc_decimal") == "dependency", chosen
        assert "femu_wire_scalar" not in chosen, chosen
        copy = (tmp / "copy.sh").read_text()
        # Bytes outside the registry must not change (script ID is computed from verify-pal.sh at $0).
        assert outside(copy) == outside(original)
        registered = [line.split('"')[1] for line in copy.splitlines() if line.startswith("verify_kernel ")]
        assert sorted(registered) == sorted(chosen), (registered, chosen)
        # Exclude the named kernel's stamp; keep dependency and unrelated stamps.
        assert (tmp / "stamps").read_text().split() == ["femu_svc_ascii@bb.ok", "other@cc.ok"]

        # Entries written with continuation lines (\\) are copied verbatim.
        result, chosen = select(tmp, "femu_utf8")
        assert result.returncode == 0, result.stderr
        copy = (tmp / "copy.sh").read_text()
        head = 'verify_kernel "femu_utf8"'
        entry = original[original.index(head):]
        entry = entry[:entry.index("\n", entry.index("\n") + 1) + 1]
        assert entry.endswith("\n") and "\\\n" in entry and entry in copy, entry

        # --add includes the kernel proving that function.
        result, chosen = select(tmp, "femu_wire_scalar", "--add", "femu_svc_lower")
        assert result.returncode == 0, result.stderr
        assert chosen.get("femu_svc_ascii") == "dependency", chosen

        # --translate-only strips planning and proving and omits the success summary.
        result, chosen = select(tmp, "femu_auth_scan", "--translate-only")
        assert result.returncode == 0, result.stderr
        copy = (tmp / "copy.sh").read_text()
        assert "schedule_kernels" not in copy[copy.index(END):] and "femu_finish" not in copy[copy.index(END):]

        # Reject unregistered labels and functions proved by no kernel.
        result, _ = select(tmp, "no_such_kernel")
        assert result.returncode != 0 and "not registered" in result.stderr
        result, _ = select(tmp, "femu_auth_scan", "--add", "no_such_function")
        assert result.returncode != 0 and "no registered kernel proves" in result.stderr
    print("test-prove-kernel: ok")


if __name__ == "__main__":
    main()
