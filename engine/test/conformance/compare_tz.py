#!/usr/bin/env python3
"""Checks the time zone code the scheduler and calendar clock moves use (native/functions/femu_functions.c: the TZif
reader, the POSIX TZ footer rules, UTC to local and local to UTC) against CPython's zoneinfo, an independent TZif
and POSIX TZ implementation, through test/conformance/misc_driver.c (tz mode).

Both read the same bytes: every zone of the bundled IANA database (femu_tzdb_bundle.c) is loaded into
zoneinfo.ZoneInfo.from_file, so the release cannot differ.

  - UTC to local: at every transition and one second either side, in the footer's years (2038 to 2400 and 9998),
    and at random instants from 1800 to 2200, local = utc + zoneinfo's utcoffset.
  - Local to UTC: around every transition (inside a repeated hour and a skipped one) and at random times, the
    earlier UTC instant whose local time is this one; in a skipped time, the time carried forward by the gap
    (local minus the offset 30 hours earlier, as femu_calendar_utc documents).

usage: compare_tz.py [--random N] [--seed S] [--zones REGEX]
"""
import argparse
import datetime
import io
import os
import random
import re
import struct
import subprocess
import sys
import threading
import zoneinfo

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "misc_driver")
UTC = datetime.timezone.utc
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=UTC)
LO = int((datetime.datetime(1800, 1, 2, tzinfo=UTC) - EPOCH).total_seconds())
HI = int((datetime.datetime(9999, 12, 30, tzinfo=UTC) - EPOCH).total_seconds())


class Driver:
    def __init__(self):
        self.p = subprocess.Popen([DRIVER, "tz"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def batch(self, lines):
        def feed():
            for line in lines:
                self.p.stdin.write(line + "\n")
            self.p.stdin.flush()
        writer = threading.Thread(target=feed)
        writer.start()
        out = [self.p.stdout.readline().rstrip("\n") for _ in lines]
        writer.join()
        return out


def transitions(tzif):
    """The 64-bit transition times of a TZif v2+ file (version 1 data block skipped), for sampling only."""
    def header(at):
        counts = struct.unpack(">6l", tzif[at + 20:at + 44])
        return counts  # isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt
    isut, isstd, leap, timecnt, typecnt, charcnt = header(0)
    if tzif[4:5] == b"\x00":
        return list(struct.unpack(f">{timecnt}l", tzif[44:44 + 4 * timecnt]))
    v1 = 44 + timecnt * 5 + typecnt * 6 + charcnt + leap * 8 + isstd + isut
    isut, isstd, leap, timecnt, typecnt, charcnt = header(v1)
    start = v1 + 44
    return list(struct.unpack(f">{timecnt}q", tzif[start:start + 8 * timecnt]))


def offset(zone, utc):
    return int(datetime.datetime.fromtimestamp(utc, tz=UTC).astimezone(zone).utcoffset().total_seconds())


def local_to_utc(zone, local):
    naive = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=local)
    valid = []
    for fold in (0, 1):
        u = int((naive.replace(tzinfo=zone, fold=fold) - EPOCH).total_seconds())
        if u + offset(zone, u) == local:
            valid.append(u)
    if valid:
        return min(valid)
    return local - offset(zone, local - 108000)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--random", type=int, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--zones", default=".")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    drv = Driver()
    failures = checks = 0
    shown = 0
    names = drv.batch(["N"])[0].split(" ")
    release, names = names[0], [n for n in names[1:] if re.search(args.zones, n)]
    # Factory names no place: the scheduler and the clock refuse it (femu_functions.c fn_load_iana_tzif_zone),
    # as the reference does. Checked to be refused, then left out of the comparison.
    if "Factory" in names:
        checks += 1
        if drv.batch(["L Factory 0"])[0] != "nozone":
            failures += 1
            print("  FAIL Factory is not refused")
        names.remove("Factory")
    blobs = drv.batch([f"B {n}" for n in names])
    for name, blob in zip(names, blobs):
        tzif = bytes.fromhex(blob)
        zone = zoneinfo.ZoneInfo.from_file(io.BytesIO(tzif), key=name)
        times = [t for t in transitions(tzif) if LO < t < HI]
        utcs = set()
        for t in times:
            utcs.update((t - 1, t, t + 1))
        for year in (2038, 2050, 2100, 2400, 9998):
            base = int((datetime.datetime(year, 1, 1, tzinfo=UTC) - EPOCH).total_seconds())
            utcs.update(base + rng.randrange(366 * 86400) for _ in range(8))
        utcs.update(rng.randrange(LO, int((datetime.datetime(2200, 1, 1, tzinfo=UTC) - EPOCH).total_seconds()))
                    for _ in range(args.random))
        utcs = sorted(utcs)
        locals_ = set()
        for t in times:
            before, after = offset(zone, t - 1), offset(zone, t)
            for edge in (t + before, t + after):
                locals_.update(edge + d for d in (-3601, -1, 0, 1, 1799, 3599, 3600))
        locals_.update(u + offset(zone, u) for u in rng.sample(utcs, min(len(utcs), args.random)))
        locals_ = sorted(x for x in locals_ if LO + 200000 < x < HI - 200000)
        lines = [f"L {name} {u}" for u in utcs] + [f"U {name} {x}" for x in locals_]
        want = [str(u + offset(zone, u)) for u in utcs] + [str(local_to_utc(zone, x)) for x in locals_]
        got = drv.batch(lines)
        for line, w, g in zip(lines, want, got):
            checks += 1
            if w != g:
                failures += 1
                if shown < 12:
                    shown += 1
                    print(f"  FAIL {line}: zoneinfo {w} server {g}")
    print(f"tzdb {release}: {len(names)} zones, {checks} checks, {failures} differences")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
