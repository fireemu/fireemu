#!/usr/bin/env python3
"""prove-kernel.py の選び方を、本物の scripts/verify-pal.sh の登録で確かめる（F*は動かさない）。"""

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
        # femu_auth_scan.h は femu_svc_ascii.h と femu_svc_decimal.h を読む。その2つのカーネルが依存に入り、関係ないものは入らない。
        result, chosen = select(tmp, "femu_auth_scan", stamps="femu_auth_scan@aa.ok\nfemu_svc_ascii@bb.ok\nother@cc.ok\n")
        assert result.returncode == 0, result.stderr
        assert chosen["femu_auth_scan"] == "target", chosen
        assert chosen.get("femu_svc_ascii") == "dependency", chosen
        assert chosen.get("femu_svc_decimal") == "dependency", chosen
        assert "femu_wire_scalar" not in chosen, chosen
        copy = (tmp / "copy.sh").read_text()
        # 登録の外は1バイトも変えない（スクリプトIDが $0 の verify-pal.sh から計算されるため）。
        assert outside(copy) == outside(original)
        registered = [line.split('"')[1] for line in copy.splitlines() if line.startswith("verify_kernel ")]
        assert sorted(registered) == sorted(chosen), (registered, chosen)
        # 名指したカーネルの証跡は使わせない。依存と無関係の証跡は残す。
        assert (tmp / "stamps").read_text().split() == ["femu_svc_ascii@bb.ok", "other@cc.ok"]

        # 継続行（\\）で書いた登録もそのまま写す。
        result, chosen = select(tmp, "femu_utf8")
        assert result.returncode == 0, result.stderr
        copy = (tmp / "copy.sh").read_text()
        head = 'verify_kernel "femu_utf8"'
        entry = original[original.index(head):]
        entry = entry[:entry.index("\n", entry.index("\n") + 1) + 1]
        assert entry.endswith("\n") and "\\\n" in entry and entry in copy, entry

        # --add は、その関数を証明するカーネルを足す。
        result, chosen = select(tmp, "femu_wire_scalar", "--add", "femu_svc_lower")
        assert result.returncode == 0, result.stderr
        assert chosen.get("femu_svc_ascii") == "dependency", chosen

        # --translate-only は計画と証明を外し、成功の要約も出さない。
        result, chosen = select(tmp, "femu_auth_scan", "--translate-only")
        assert result.returncode == 0, result.stderr
        copy = (tmp / "copy.sh").read_text()
        assert "schedule_kernels" not in copy[copy.index(END):] and "femu_finish" not in copy[copy.index(END):]

        # 登録されていないラベル、どのカーネルも証明しない関数は拒む。
        result, _ = select(tmp, "no_such_kernel")
        assert result.returncode != 0 and "not registered" in result.stderr
        result, _ = select(tmp, "femu_auth_scan", "--add", "no_such_function")
        assert result.returncode != 0 and "no registered kernel proves" in result.stderr
    print("test-prove-kernel: ok")


if __name__ == "__main__":
    main()
