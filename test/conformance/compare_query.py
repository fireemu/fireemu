"""Compare ordered results, aggregation, rules, conditions, lexical analysis and local time."""
import collections
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import urllib.request
import zoneinfo

from query_inputs import ROOT, rows

DATA = Path("build/query-data")
PIN = "ceb24d4080137d70833f86c25659c1331b80a387"
UCD = "https://www.unicode.org/Public/17.0.0/ucd/"


def fixture(name, url, digest):
    path = DATA / name
    if not path.exists():
        DATA.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(url)
        path.write_bytes(data)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(path)
    return data


def admin_cases():
    # firebase-admin-node 797da363c185ede494363fe9f10cc010b6ff8ea7,
    # test/unit/remote-config/condition-evaluator.spec.ts. Use only shared
    # operators and real hash inputs, excluding cases with a stubbed digest.
    for limit, expected in [(100, True), (0, False)]:
        yield ["condition", f"percent('abcdef') <= {limit}", {}, "123"], expected
    at = int.from_bytes(hashlib.sha256(b"abcdef.123").digest(), "big") % 100000000
    for threshold in [at - 1, at]:
        percent = f"{threshold // 1000000}.{threshold % 1000000:06d}"
        yield ["condition", f"percent('abcdef') <= {percent}", {}, "123"], at <= threshold
    for op, actual, expected in [
        (".contains(['foo','biz'])", "foobar", True),
        (".contains(['foo','biz'])", "bar", False),
        (".notContains(['foo','biz'])", "bar", True),
        (".notContains(['foo','biz'])", "foobar", False),
        (".exactlyMatches(['foo','bar'])", "bar", True),
        (".exactlyMatches(['foo','biz'])", "foobar", False),
        (" == 5", "5", True), (" == 5", "6", False),
    ]:
        yield ["condition", "app.customSignal['n']" + op, {"n": actual}, "123"], expected


def external():
    for suffix in ("\u0301", "\ufe0f"):
        for mode in ("index", "search"):
            yield [mode, "字" + suffix, None, None]
    for literal in ("0x10000000000000000", "0x" + "f" * 32, "0x1" + "0" * 32,
                    "-0x8" + "0" * 31, "-0x9" + "0" * 31):
        yield ["json5", "{a:" + literal + "}", None, None]
    archive = fixture("query-json5.tar.gz", f"https://codeload.github.com/json5/json5-tests/tar.gz/{PIN}",
                      "30d041035ce29dc4f01d1836b7885c89689fc1bdee4c384bc2bc113c737c0a28")
    with tarfile.open(fileobj=io.BytesIO(archive)) as corpus:
        for entry in corpus:
            if entry.isfile() and entry.name.endswith((".json", ".json5", ".txt", ".js")):
                yield ["json5", corpus.extractfile(entry).read().decode(), None, None]
    word = fixture("query-word.txt", UCD + "auxiliary/WordBreakTest.txt",
                   "1de23a75f37904abc7d206239ee8d34f8fdf0fb4ab32a7174dfbabbde25419b2")
    norm = fixture("query-norm.txt", UCD + "NormalizationTest.txt",
                   "5019ffd530751a741900c849c0e010332f142a3612234639bd200b82138a87db")
    for source in (word, norm):
        for line in source.decode().splitlines():
            raw = line.partition("#")[0].strip()
            if not raw or raw.startswith("@"):
                continue
            codes = raw.partition(";")[0].replace("÷", " ").replace("×", " ")
            text = "".join(chr(int(code, 16)) for code in codes.split())
            for mode in ("index", "search"):
                yield [mode, text, None, None]


def batch(cmd, lines):
    output = subprocess.run(cmd, input="".join(line + "\n" for line in lines),
                            text=True, stdout=subprocess.PIPE, check=True).stdout
    result = output.split("\n")
    if result.pop() or len(result) != len(lines):
        raise RuntimeError(f"{cmd}: expected {len(lines)}, got {len(result)}")
    return result


def firestore(inputs):
    requests = []

    def add(action, body):
        requests.append(f"POST\t/v1/{ROOT}:{action}\t{json.dumps(body).encode().hex()}")

    add("commit", {"writes": [{"update": doc} for doc in inputs[0][1]]})
    for _, query in inputs[1:]:
        add("runQuery", {"structuredQuery": query})
        add("runAggregationQuery", {"structuredAggregationQuery": {
            "structuredQuery": query, "aggregations": [{"alias": "n", "count": {}}]}})
    responses = []
    for i, line in enumerate(batch(["build/femu_cli", "diff-m5"], requests)):
        status, body = line.split("\t")
        if status != "200":
            raise RuntimeError(f"request {i}: HTTP {status}")
        responses.append(json.loads(bytes.fromhex(body)))
    if len(responses[0]["writeResults"]) != len(inputs[0][1]):
        raise RuntimeError("incomplete seed commit")
    yield True
    for items, agg in zip(responses[1::2], responses[2::2]):
        if len(agg) != 1 or not items:
            raise RuntimeError("unexpected query response count")
        names = [item["document"]["name"] for item in items if "document" in item]
        yield [names, int(agg[0]["result"]["aggregateFields"]["n"]["integerValue"])]


def calendar(inputs):
    names = sorted({row[1] for row in inputs})
    version, *blobs = batch(["build/conformance/misc_driver", "tz"], ["N"] + ["B " + n for n in names])
    if version.split()[0] != "2026f":
        raise ValueError("unexpected tzdb release")
    zones = {n: zoneinfo.ZoneInfo.from_file(io.BytesIO(bytes.fromhex(blob)))
             for n, blob in zip(names, blobs)}
    for mode, name, instant, unit in inputs:
        local = dt.datetime.fromtimestamp(instant, zones[name])
        if mode == "extract":
            yield getattr(local, unit)
        else:
            fields = dict(second=0, minute=0, fold=0)
            if unit != "hour":
                fields["hour"] = 0
            if unit in ("month", "year"):
                fields["day"] = 1
            if unit == "year":
                fields["month"] = 1
            truncated = local.replace(**fields)
            yield None if truncated.utcoffset() != truncated.replace(fold=1).utcoffset() else int(truncated.timestamp())


def main():
    data = list(map(json.loads, Path(sys.argv[2]).read_text().splitlines())) if len(sys.argv) > 2 else list(rows(42, 200))
    admin = {}
    for row, outcome in admin_cases():
        admin[len(data)] = outcome
        data.append(row)
    data.extend(external())
    names = batch(["build/conformance/misc_driver", "tz"], ["N"])[0].split()[1:]
    for name in names:
        if name != "Factory":
            for instant in (1798761600, 1814400000):
                data.append(["extract", name, instant, "hour"])
                data.append(["trunc", name, instant, "day"])
    fs = {"seed", "query"}
    clock = {"extract", "trunc"}
    actual_fs = iter(firestore([r for r in data if r[0] in fs]))
    expected_clock = iter(calendar([r for r in data if r[0] in clock]))
    actual = iter(map(json.loads, batch(["build/conformance/query_driver"],
                                       [json.dumps(r) for r in data if r[0] not in fs])))
    expected = iter(map(json.loads, batch([sys.argv[1], "query-fuzz"],
                                         [json.dumps(r) for r in data if r[0] not in clock])))
    pins = json.loads(Path(__file__).with_name("query_known_differences.json").read_text())
    remaining = {}
    for key, pin in pins.items():
        if not pin["reason"].strip() or type(pin["count"]) is not int or pin["count"] <= 0:
            raise ValueError(f"invalid pin {key}")
        remaining[key] = pin["count"]
    known = 0
    counts = collections.Counter()
    failed = collections.Counter()
    for i, row in enumerate(data):
        mode = row[0]
        c = next(actual_fs if mode in fs else actual)
        ref = next(expected_clock if mode in clock else expected)
        if i in admin and ref is not admin[i]:
            raise ValueError(f"reference disagrees with Admin SDK case {i}")
        counts[mode] += 1
        if type(c) != type(ref) or c != ref:
            payload = json.dumps([row, c, ref], sort_keys=True, separators=(",", ":"))
            key = hashlib.sha256(payload.encode()).hexdigest()
            if remaining.get(key, 0):
                remaining[key] -= 1
                known += 1
                continue
            failed[mode] += 1
            if failed[mode] <= 4:
                print(f"unexpected {mode} #{counts[mode]} sha256={key}")
    for key, count in remaining.items():
        if count:
            failed["stale"] += count
            print(f"stale pin {key}")
    print(f"known differences: {known}")
    print(counts, failed)
    print(f"{sum(counts.values())} checks, {sum(failed.values())} failures")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
