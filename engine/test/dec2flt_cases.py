#!/usr/bin/env python3
"""Texts for the differential test of femu_dec2flt (scripts/dec2flt-diff.sh), one per line on stdout.

  dec2flt_cases.py <seed> <count>

- the exact decimal expansions of midpoints between adjacent binary64 and binary32 values (random and at the
  subnormal, normal and overflow boundaries), the same with the last digit +-1, cut short, or followed by a long tail;
- the known hard cases from the literature;
- the inputs that abort macOS strtod (test/data/dec2flt/*.txt);
- the shapes of verification/pict/dec2flt_text.tsv (not signed again: they have their own sign).
"""
from fractions import Fraction
from pathlib import Path
import random
import sys

HARD = [
    # Paxson, "A Program for Testing IEEE Decimal-Binary Conversion" (1991); Vern Paxson / David Gay test cases
    "9e-265", "85e-37", "623e100", "3571e266", "3426e-195", "7e-27", "37e-161", "5017e-217", "53e174",
    "47e-276", "9e+300", "8e-300", "5e-324", "8.533e+68", "4.1006e-184", "9.998e+307", "9.9538452227e-280",
    "6.47660115e-260", "7.4e+47", "5.92e+48", "7.35e+66", "8.32116e+55",
    # Rick Regan (exploringbinary.com): strtod bugs in glibc, Visual C++, Java and PHP
    "2.2250738585072011e-308", "2.2250738585072012e-308", "2.2250738585072014e-308",
    "2.2250738585072013e-308", "2.225073858507201136057409796709131975934819546351645648e-308",
    "0.0000008589973", "1.00000000000000011102230246251565404236316680908203125",
    "1.00000000000000011102230246251565404236316680908203124",
    "1.00000000000000011102230246251565404236316680908203126",
    "9007199254740993", "9007199254740992.9999999999999999999999999999", "9007199254740993.0000000000000000000000001",
    "7.4109846876186982e-324", "2.4703282292062327e-324", "2.4703282292062328e-324",
    "2.47032822920623272088e-324", "4.9406564584124654e-324", "1.7976931348623157e308",
    "1.7976931348623158e308", "1.7976931348623159e308", "1.797693134862315807e308", "1.797693134862315708e308",
    "179769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416"
    "692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959"
    "62259705361233024543958221686808006021426869054800017548779712437203183279541700000000000000000000000",
    "1e23", "8.98846567431158e307", "6.631236846766476e-316", "3.234883213035457e-308",
    "4.9406564584124654417656879286822137236505980e-324", "2.4703282292062327208828439643411068618252990130716238221279284125033775364e-324",
    "1.4e-45", "7.0064923216240854e-46", "7.006492321624085354618647916449580656401309709382578858785341419448955413429303e-46",
    "3.4028235677973366e38", "3.4028235677973362e38", "340282356779733661637539395458142568448",
    "1.17549435e-38", "1.1754942807573643e-38", "1.1754943508222875e-38", "16777217", "16777216.000000001",
    "0.1", "0.2", "0.3", "1e-400", "1e400", "-0", "-0.0e0", "0e999999999", "1e-999999999", "0.000000000000000000000000",
    "1" + "0" * 400 + "e-400", "0." + "0" * 400 + "1e400", "1" * 800, "0." + "1" * 800,
    "4.9e-324", "4.8e-324", "2.5e-324", "2.4e-324", "1.8e308", "1.7e308",
    "123456789012345678901234567890e-30", "0.10000000000000000555111512312578270211815834045410156250",
    "0.100000000000000005551115123125782702118158340454101562500000000000001",
    "0.100000000000000005551115123125782702118158340454101562499999999999999",
    "1e308", "1e309", "1e-307", "1e-308", "1e-309", "1e-323", "1e-324", "1e-325",
    "18446744073709551615", "18446744073709551616", "18446744073709551617", "9223372036854775807",
    "10000000000000000000000", "1000000000000000000000000", "99999999999999999999e-20",
    "1.000000000000000000000000000000000000000000000000000000001",
]


def value_of(bits, sig, bias):
    e = bits >> sig
    m = bits & ((1 << sig) - 1)
    if e == 0:
        return Fraction(m, 1) * Fraction(2) ** (1 - bias - sig)
    return Fraction(m + (1 << sig)) * Fraction(2) ** (e - bias - sig)


def decimal(x):
    """The exact decimal expansion of a dyadic fraction x >= 0, as a string with a point."""
    num, den = x.numerator, x.denominator
    # den is a power of two: multiply by 5^k to make it 10^k
    k = den.bit_length() - 1
    assert den == 1 << k
    digits = str(num * 5 ** k)
    if k == 0:
        return digits
    digits = digits.rjust(k + 1, "0")
    return digits[:-k] + "." + digits[-k:]


def scientific(text):
    """Rewrites a plain decimal as d.ddd...e<exp> sometimes, to vary the shape."""
    whole, _, frac = text.partition(".")
    raw = (whole + frac).lstrip("0")
    if not raw:
        return text
    exp = len(whole.lstrip("0")) - 1 if whole.lstrip("0") else -(len(frac) - len(frac.lstrip("0")) + 1)
    return raw[0] + ("." + raw[1:] if len(raw) > 1 else "") + "e" + str(exp)


def bump(text, delta):
    """The last digit +-delta (skipping when it would leave 0-9)."""
    for i in range(len(text) - 1, -1, -1):
        if text[i].isdigit():
            d = int(text[i]) + delta
            if 0 <= d <= 9:
                return text[:i] + str(d) + text[i + 1:]
            return None
    return None


def midpoints(rng, sig, bias, top, count):
    out = []
    for _ in range(count):
        r = rng.random()
        if r < 0.15:
            bits = rng.randrange(0, 1 << 12)  # tiny subnormals
        elif r < 0.25:
            bits = rng.randrange((1 << sig) - (1 << 12), (1 << sig) + (1 << 12))  # around the smallest normal
        elif r < 0.35:
            bits = rng.randrange(top - (1 << 12), top)  # the largest finite values
        else:
            bits = rng.randrange(0, top)
        lo = value_of(bits, sig, bias)
        hi = value_of(bits + 1, sig, bias)  # bits + 1 == top is infinity's place: 2^(emax+1), the overflow boundary
        mid = (lo + hi) / 2
        text = decimal(mid)
        if rng.random() < 0.3:
            text = scientific(text)
        variants = [text]
        for delta in (1, -1):
            b = bump(text, delta)
            if b:
                variants.append(b)
        variants.append(text + "0" * rng.randrange(1, 50) + "1" if "e" not in text else text)
        cut = text.split("e")[0]
        if len(cut) > 20:
            variants.append(cut[: rng.randrange(18, len(cut))] + ("e" + text.split("e")[1] if "e" in text else ""))
        out += variants
    return out


def shapes():
    """One text per row of the PICT table."""
    whole = {"empty": "", "zeros": "000", "short": "12", "nineteen": "1234567890123456789",
             "twenty": "90071992547409930000", "long": "9" * 300}
    fraction = {"none": "", "bare_point": ".", "zeros": "." + "0" * 30, "short": ".25",
                "nonzero_last": "." + "0" * 800 + "1", "long": "." + "37" * 400}
    exponent = {"none": "", "lower": "e5", "upper_plus": "E+07", "upper_minus": "E-2", "saturated": "e-" + "9" * 40, "empty": "e+"}
    out = []
    rows = (Path(__file__).resolve().parent.parent / "verification/pict/dec2flt_text.tsv").read_text().splitlines()
    for row in rows[1:]:
        sign, w, f, e, tail = row.split("\t")
        size = len(whole[w])
        exp = f"e{-322 - size}" if e == "to_subnormal" else f"e{309 - size}" if e == "to_overflow" else exponent[e]
        out.append({"none": "", "minus": "-", "plus": "+"}[sign] + whole[w] + fraction[f] + exp
                   + {"none": "", "space": " ", "letter": "x"}[tail])
    return out


def main():
    seed, count = int(sys.argv[1]), int(sys.argv[2])
    rng = random.Random(seed)
    lines = list(HARD)
    for path in sorted((Path(__file__).resolve().parent / "data/dec2flt").glob("*.txt")):
        lines.append(path.read_text().strip())
    per = max(1, count // 8)
    lines += midpoints(rng, 52, 1023, 0x7FF << 52, per)
    lines += midpoints(rng, 23, 127, 0xFF << 23, per)
    signed = []
    for t in lines:
        r = rng.random()
        signed.append(("-" + t) if r < 0.2 else ("+" + t) if r < 0.3 else t)
    sys.stdout.write("\n".join(shapes() + signed) + "\n")


main()
