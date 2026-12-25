"""Compare synthetic emulator seeds with the reference signer's Rust dependencies."""

import os
import random
import subprocess

# RFC 8439 Appendix A.1, test vector #1 (counter, key and nonce all zero).
ZERO_BLOCK = (
    "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
    "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
)


def main():
    rng = random.Random(8439)
    seeds = [0, 1, 42, 2**32 - 1, 2**32, 2**63 - 1, 2**63, 2**64 - 1]
    seeds.extend(rng.getrandbits(64) for _ in range(56))
    actual = subprocess.check_output(
        ["build/conformance/seeded_driver"],
        text=True, input="".join(f"{s:016x}\n" for s in seeds),
    ).splitlines()
    if not actual or actual.pop(0) != ZERO_BLOCK:
        raise SystemExit("RFC 8439 block mismatch")
    oracle_bin = os.environ.get("FEMU_CONFORMANCE_ORACLE", "build/conformance-oracle/release/conformance-oracle")
    expected = subprocess.check_output(
        [oracle_bin, "seeded"],
        text=True, input="".join(f"{s}\n" for s in seeds),
    ).splitlines()
    if len(actual) != len(seeds) or len(expected) != len(seeds):
        raise SystemExit(f"Expected {len(seeds)} rows, C={len(actual)}, Rust={len(expected)}")
    for index, (got, want) in enumerate(zip(actual, expected)):
        if len(want) != 1024 or len(got) != 1024:
            raise SystemExit(f"Invalid output length at row {index}")
        if got[:512] != want[:512]:
            raise SystemExit(f"ChaCha20Rng mismatch at row {index}")
        if got[512:] != want[512:]:
            raise SystemExit(f"RSA-2048 modulus mismatch at row {index}")
    print(f"seeded: {len(seeds)} RSA moduli, {4 * len(seeds)} ChaCha20 blocks, 2 RFC 8439 vectors, {5 * len(seeds) + 2} cases, 0 differences")


if __name__ == "__main__":
    main()
