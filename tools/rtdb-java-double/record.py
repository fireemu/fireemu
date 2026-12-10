#!/usr/bin/env python3
"""公式のRTDBエミュレータ（firebase-database-emulator v4.11.2）が浮動小数点数をどう書くかを記録する。

使い方（ポートはport-registryで確保する）:

    python3 ~/.agents/skills/port-registry/scripts/portctl.py run --service rtdb-jar --range 19000-19999 -- \
        sh -c 'java -Duser.language=en -jar ~/.cache/firebase/emulators/firebase-database-emulator-v4.11.2.jar --port $PORT --host 127.0.0.1'
    python3 tools/rtdb-java-double/record.py <port> > crates/fireemu-adapter-database/tests/fixtures/java-double-official-emulator-4.11.2.tsv

入力は乱数の種を固定して作るので、同じjarとJREなら同じ表になる。各行は「PUTした本文の数値<TAB>GETで返った数値」。
"""

from __future__ import annotations

import math
import random
import struct
import sys
import urllib.request


def from_bits(bits: int) -> float:
    return struct.unpack(">d", struct.pack(">Q", bits))[0]


def exact_ties() -> list[float]:
    """10^7未満の正規化数で、正確な10進展開がちょうど17桁か18桁で5で終わり、最短がそれより1桁短いもの
    （最短の候補2つが同じだけ近い）。

    m * 2^-k の展開は m * 5^k の桁なので、m * 5^k がその桁数になる奇数mを小さい順に試す。
    """
    found: list[float] = []
    for length in (18, 17):
        plain: list[float] = []
        small: list[float] = []
        for k in range(1, 60):
            p = 5**k
            low = -(-(10 ** (length - 1)) // p)
            for m in range(low | 1, min(10**length // p, low + 4000), 2):
                x = math.ldexp(m, -k)
                if x < sys.float_info.min or x >= 1e7 or m * p >= 10**length:
                    continue
                if len(repr(x).split("e")[0].replace(".", "").strip("0")) != length - 1:
                    continue
                (plain if x >= 1e-3 else small).append(x)
        found += plain[:12] + plain[-12:] + small[:12] + small[-12:]
    return found


def inputs() -> list[str]:
    rng = random.Random(20261210)
    # 手で選んだ境界値は正と負の両方を必ず記録する。
    fixed: list[float] = []
    values: list[float] = fixed
    # 手で選んだ値: 同じだけ近い17桁の候補が2つ、通常表記の端、2^53の隣。
    values += [1000000000000000.25, 1000000000000000.75, -1000000000000000.25, 1e23, 2e-3, 5.0, 9007199254740993.5]
    values += [0.001, math.nextafter(0.001, 0.0), 1e7, math.nextafter(1e7, 0.0), 1.7976931348623157e308]
    # 17桁の非正規化数（負も）。
    values += [s * from_bits(b) for b in (2**52 - 1, 2**52 - 60, 2**51 + 12345) for s in (1.0, -1.0)]
    # 通常表記の帯と10^-3未満の帯で、同じだけ近い最短の候補が2つある値（正と負）。
    values += [s * v for v in exact_ties() for s in (1.0, -1.0)]
    # 最小の非正規化数の近く（1桁で足りるが、Javaは2桁で最も近いものを書く）。
    values += [from_bits(k) for k in range(1, 64)]
    values += [from_bits(k) for k in (100, 101, 1000, 1001, 2**20, 2**30, 2**40, 2**52 - 1, 2**52)]
    # ここからは符号を乱数で選ぶ。
    values = []
    # 10の累乗とその隣（指数表記と通常表記の境目を含む）。
    for e in range(-323, 309):
        v = float(f"1e{e}")
        values += [v, math.nextafter(v, 0.0), math.nextafter(v, math.inf)]
    # 2の累乗。
    values += [math.ldexp(1.0, e) for e in range(-1074, 1024)]
    # 正規化数の2の累乗の両隣（丸め区間が上下で非対称になる境目）。
    for e in range(-1022, 1024):
        v = math.ldexp(1.0, e)
        values += [math.nextafter(v, 0.0), math.nextafter(v, math.inf)]
    # 17桁の候補が2つ同じだけ近い値（1000000000000000.25など）が多い帯。
    for _ in range(400):
        values.append(1e15 + rng.randrange(0, 8 * 10**15) * 0.125)
        values.append(math.ldexp(rng.randrange(2**52, 2**53), rng.randrange(-60, 60)))
    # ビット列の乱数。
    while len(values) < 10000:
        v = from_bits(rng.getrandbits(64))
        if math.isfinite(v) and v != 0.0:
            values.append(v)
    fixed_magnitudes = {abs(v) for v in fixed}
    seen: set[float] = set()
    out: list[str] = []
    for v in fixed + values:
        if v == 0.0 or not math.isfinite(v):
            continue
        v = abs(v)
        both = v in fixed_magnitudes or rng.random() < 0.2
        for signed in (v, -v) if both else (v,):
            if signed not in seen:
                seen.add(signed)
                out.append(repr(signed))
    return out


def call(port: int, method: str, body: str | None) -> str:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/d.json?ns=javadouble",
        data=None if body is None else body.encode(),
        method=method,
        headers={"Authorization": "Bearer owner"},
    )
    with urllib.request.urlopen(request) as answer:
        return answer.read().decode()


def main() -> None:
    port = int(sys.argv[1])
    texts = inputs()
    print("# input\tofficial (firebase-database-emulator v4.11.2, written by tools/rtdb-java-double/record.py)")
    for start in range(0, len(texts), 500):
        batch = texts[start : start + 500]
        call(port, "PUT", "[" + ",".join(batch) + "]")
        got = call(port, "GET", None)
        assert got.startswith("[") and got.endswith("]"), got[:200]
        answers = got[1:-1].split(",")
        assert len(answers) == len(batch), (len(answers), len(batch))
        for sent, answer in zip(batch, answers):
            assert float(answer) == float(sent), (sent, answer)
            print(f"{sent}\t{answer}")
    call(port, "DELETE", None)


if __name__ == "__main__":
    main()
