#!/usr/bin/env python3
"""prove-kernel.sh の下請け: 名指したPALカーネルと、その証明が頼るカーネルだけを登録した verify-pal.sh の写しを作る。

  prove-kernel.py select <launcher> <out-script> <stamps-in> <stamps-out> <label>... [--add <fn>...] [--translate-only]

- <launcher>（scripts/verify-pal.sh）の登録（`# femu-registry-begin`〜`# femu-registry-end`）から、名指したラベルと、
  その翻訳単位が（直接・間接に）includeするファイルを登録元とするカーネルを残す。includeの閉包は verify-pal.sh と同じ
  INC・PAL_CPP で `clang -MM` に聞く。`--add <fn>` は、その関数を証明しているカーネルも残す（計画段階で
  「no registered kernel proves this contract of <fn>」が出たときの追加）。
- 写しは登録の外を1バイトも変えない（スクリプトIDは $0 の verify-pal.sh から計算されるので、外を変えると
  キャッシュの鍵と中身がずれる）。外が同じであることをここで確かめる。
- <stamps-in>（既存の成功証跡の名前、1行1件）から、名指したラベルの証跡を除いて <stamps-out> に書く。
  依存のカーネルは証跡を使ってよいが、名指したカーネルは毎回F*にかける（.checked の再利用はF*自身が内容で判定する）。
- `--translate-only` は、登録の後の計画・証明（schedule_kernels と femu_finish）を外し、PALの変換と診断の検査だけで
  終わる写しを作る（tmtc の --build-cmd 用。変換できない変異は「ビルド不能」として証明の判定から外れる）。
  成功証跡を書かないので、キャッシュには触れない。
- 標準出力に、残したラベル（名指し・依存の別）を書く。
"""

import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

BEGIN = "# femu-registry-begin"
END = "# femu-registry-end"


def split_launcher(text):
    begin = text.index(BEGIN)
    head_end = text.index("\n", begin) + 1
    end = text.index(END)
    return text[:head_end], text[head_end:end], text[end:]


def entries(registry):
    """登録の論理行（継続行を含む元の文字列）と、そのラベル・ソース・関数。"""
    out, pending = [], []
    for line in registry.splitlines(keepends=True):
        pending.append(line)
        if line.rstrip("\n").endswith("\\"):
            continue
        logical = "".join(pending)
        pending = []
        joined = logical.replace("\\\n", " ").strip()
        if not joined.startswith("verify_kernel "):
            continue
        words = shlex.split(joined)
        out.append({"text": logical, "label": words[1], "src": os.path.normpath(words[2]), "fns": words[3:]})
    if pending:
        sys.exit("prove-kernel: a registry line ends with a continuation")
    return out


def shell_value(head, name):
    match = re.search(rf'^{name}="([^"]*)"$', head, re.MULTILINE)
    if not match:
        sys.exit(f"prove-kernel: {name}=\"...\" not found in the launcher")
    return match.group(1).split()


def include_closure(src, inc, cpp):
    """`src` が読むファイル（自身を含む）。verify-pal.sh と同じフラグで clang のプリプロセッサに聞く。"""
    clang = "/usr/bin/clang" if os.access("/usr/bin/clang", os.X_OK) else "clang"
    result = subprocess.run([clang, "-x", "c", "-MM", "-MT", "t", *inc, *cpp, src],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"prove-kernel: clang -MM {src} failed:\n{result.stderr}")
    words = result.stdout.replace("\\\n", " ").split(":", 1)[1].split()
    return {os.path.normpath(word) for word in words} | {os.path.normpath(src)}


def select(launcher, out_script, stamps_in, stamps_out, args):
    labels, added, rest, translate_only = [], [], list(args), False
    while rest:
        word = rest.pop(0)
        if word == "--translate-only":
            translate_only = True
        elif word == "--add":
            added.append(rest.pop(0))
        else:
            labels.append(word)
    if not labels:
        sys.exit("prove-kernel: name at least one kernel label")
    text = Path(launcher).read_text()
    head, registry, tail = split_launcher(text)
    kernels = entries(registry)
    by_label = {kernel["label"]: kernel for kernel in kernels}
    missing = [label for label in labels if label not in by_label]
    if missing:
        sys.exit(f"prove-kernel: not registered in {launcher}: {' '.join(missing)}")
    inc, cpp = shell_value(head, "INC"), shell_value(head, "PAL_CPP")
    closure = set()
    for label in labels:
        closure |= include_closure(by_label[label]["src"], inc, cpp)
    keep = set(labels)
    for kernel in kernels:
        if kernel["src"] in closure or any(fn in kernel["fns"] for fn in added):
            keep.add(kernel["label"])
    unknown = [fn for fn in added if not any(fn in kernel["fns"] for kernel in kernels)]
    if unknown:
        sys.exit(f"prove-kernel: no registered kernel proves {' '.join(unknown)}")
    chosen = "".join(kernel["text"] for kernel in kernels if kernel["label"] in keep)
    copy = head + chosen + tail
    outside = lambda s: s[:s.index("\n", s.index(BEGIN)) + 1] + s[s.index(END):]
    if outside(copy) != outside(text):
        sys.exit("prove-kernel: the copy differs from the launcher outside the registry")
    if translate_only:
        copy = head + chosen + END + "\necho \"prove-kernel: translated and checked, not proved\"\n"
    Path(out_script).write_text(copy)
    stamps = Path(stamps_in).read_text().split() if Path(stamps_in).exists() else []
    trusted = [stamp for stamp in stamps if stamp.split("@", 1)[0] not in labels]
    Path(stamps_out).write_text("".join(f"{stamp}\n" for stamp in trusted))
    for kernel in kernels:
        if kernel["label"] in keep:
            role = "target" if kernel["label"] in labels else "dependency"
            print(f"{role}\t{kernel['label']}\t{kernel['src']}")


if __name__ == "__main__":
    if len(sys.argv) < 6 or sys.argv[1] != "select":
        sys.exit(__doc__)
    select(*sys.argv[2:6], sys.argv[6:])
