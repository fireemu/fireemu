#!/usr/bin/env python3
"""Run two builds of one benchmark in alternating order and compare the best times of each line."""

import subprocess
import sys

ROUNDS, ALLOWED = 12, 1.10


def main(old, new):
    best = {}
    for i in range(ROUNDS):
        for program in (old, new) if i % 2 else (new, old):
            for line in subprocess.run([program], check=True, capture_output=True, text=True).stdout.splitlines():
                name, time = line.split()
                times = best.setdefault(name, {})
                times[program] = min(times.get(program, float("inf")), float(time))
    if not best or any(len(times) != 2 or min(times.values()) <= 0 for times in best.values()):
        sys.exit("compare-benches: the two programs did not time the same lines")
    slower = 0
    for name, times in best.items():
        ratio = times[new] / times[old]
        slower += ratio > ALLOWED
        print(f"{name:22}{times[old]:11.1f} ns {times[new]:11.1f} ns {(ratio - 1) * 100:+6.1f}%{'  SLOWER' if ratio > ALLOWED else ''}")
    return slower != 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
