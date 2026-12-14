"""Compare the production Java formatter with the pinned Pipeline oracle."""
import argparse
import random
import struct
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("cli")
parser.add_argument("oracle")
parser.add_argument("--count", type=int, default=300000)
parser.add_argument("--seed", type=int, default=794)
args = parser.parse_args()
rng = random.Random(args.seed)
bits = []
for d in (0., .007814407348632812, 1000000.0004882812, 1000000000000000.25,
          2. ** -24, 2., 1e-3, 1e7, 2. ** 53, 2. ** -1022, float.fromhex("0x1.fffffffffffffp1023")):
    b = int.from_bytes(struct.pack(">d", d), "big")
    bits.extend(range(max(0, b - 4), min(0x7ff0000000000000, b + 5)))
bits.extend(range(1, 1025))
bits.extend(i << 52 for i in range(1, 2047))
bits += [b | (1 << 63) for b in bits]
for _ in range(args.count):
    b = rng.getrandbits(64)
    while (b >> 52) & 2047 == 2047:
        b = rng.getrandbits(64)
    bits.append(b)
for start in range(0, len(bits), 8192):
    batch = [f"{b:016x}\n" for b in bits[start:start+8192]]
    expected = subprocess.check_output([args.oracle], input="".join(batch), text=True).splitlines()
    actual = subprocess.check_output([args.cli, "diff-rtdb"], input="".join("&D\t"+b for b in batch), text=True).splitlines()
    assert len(actual) == len(expected) == len(batch)
    for b, c, rust in zip(batch, actual, expected):
        assert c == rust, (b.strip(), c, rust)
print(f"Pipeline doubles: {len(bits)} cases, 0 differences, seed {args.seed}")
