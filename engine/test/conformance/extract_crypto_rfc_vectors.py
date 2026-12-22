#!/usr/bin/env python3
"""Extracts test vectors from RFC texts into test/conformance/crypto-cases/rfc.json, as requests for
test/conformance/crypto_driver.c and the result each must give. Only vectors NIST CAVP and Wycheproof do not cover
are taken: MD5 (RFC 1321), CRC32C (RFC 3720 B.4), BLAKE2b (RFC 7693 Appendix A), scrypt (RFC 7914 section 12),
Argon2 (RFC 9106 section 5), HOTP (RFC 4226 Appendix D), TOTP with SHA-1 (RFC 6238 Appendix B) and Base64/Base32
(RFC 4648 section 10).

usage: extract_crypto_rfc_vectors.py RFC_DIR > test/conformance/crypto-cases/rfc.json
(RFC_DIR holds rfcNNNN.txt from https://www.rfc-editor.org/rfc/)
"""
import json
import os
import re
import sys

HEXLINE = re.compile(r"^\s*((?:[0-9A-Fa-f]{2}\s*)+)$")


def read(d, n):
    with open(os.path.join(d, f"rfc{n}.txt"), encoding="utf-8") as f:
        return f.read().splitlines()


def hex_after(lines, i, label):
    """The bytes after `label` on line i and on the continuation lines that hold only hex bytes."""
    first = lines[i].split(label, 1)[1]
    out = re.sub(r"\s", "", first)
    j = i + 1
    while j < len(lines) and HEXLINE.match(lines[j]):
        out += re.sub(r"\s", "", lines[j])
        j += 1
    return out.lower()


def ascii_hex(s):
    return s.encode().hex() or "-"


def md5(lines):
    text = "\n".join(lines)
    out = []
    for m in re.finditer(r'MD5 \("((?:[^"]|\n)*?)"\) =\s*([0-9a-f]{32})', text):
        out.append(("RFC 1321 A.5", ["md5", ascii_hex(m.group(1).replace("\n", ""))], m.group(2)))
    assert len(out) == 7, len(out)
    return out


def crc32c(lines):
    inputs = {"zeroes": bytes(32), "ones": b"\xff" * 32, "incrementing": bytes(range(32)),
              "decrementing": bytes(range(31, -1, -1))}
    out, current = [], None
    for line in lines:
        m = re.match(r"\s+32 bytes of (zeroes|ones|incrementing|decrementing)", line)
        if m:
            current = m.group(1)
        m = re.match(r"\s+CRC:\s+((?:[0-9a-f]{2}\s?){4})$", line)
        if m and current:
            le = bytes.fromhex(m.group(1).replace(" ", ""))  # the RFC lists the CRC bytes as sent, low byte first
            out.append(("RFC 3720 B.4", ["crc32c", inputs[current].hex()], le[::-1].hex()))
            current = None
    assert len(out) == 4, len(out)
    return out


def blake2b(lines):
    i = next(k for k, l in enumerate(lines) if 'BLAKE2b-512("abc") =' in l)
    return [("RFC 7693 Appendix A", ["blake2b", "64", ascii_hex("abc")], hex_after(lines, i, "="))]


def scrypt(lines):
    out = []
    for i, line in enumerate(lines):
        m = re.match(r'\s+scrypt \(P="([^"]*)", S="([^"]*)",', line)
        if not m:
            continue
        params = re.match(r"\s+N=(\d+), r=(\d+), p=(\d+), dk[Ll]en=(\d+)\) =", lines[i + 1])
        n, r, p, dklen = (int(x) for x in params.groups())
        expect = "".join(re.sub(r"\s", "", lines[i + 2 + k]) for k in range(4))
        log_n = n.bit_length() - 1
        assert 1 << log_n == n and len(expect) == 2 * dklen
        out.append(("RFC 7914 section 12", ["scrypt", ascii_hex(m.group(1)), ascii_hex(m.group(2)), str(log_n), str(r),
                                            str(p), str(dklen)], expect))
    assert len(out) == 4, len(out)
    return out


def argon2(lines):
    out = []
    for name, variant in (("5.1.", "d"), ("5.2.", "i"), ("5.3.", "id")):
        start = next(k for k, l in enumerate(lines) if l.startswith(name) and "Test Vectors" in l)
        end = next(k for k in range(start + 1, len(lines)) if re.match(r"^(5\.\d|6)\.", lines[k]))
        sec = lines[start:end]
        get = lambda label: hex_after(sec, next(k for k, l in enumerate(sec) if label in l), label)
        body = " ".join(sec)
        mem = int(re.search(r"Memory: (\d+) KiB", body).group(1))
        passes = int(re.search(r"Passes: (\d+)", body).group(1))
        lanes = int(re.search(r"Parallelism: (\d+) lanes", body).group(1))
        tag_len = int(re.search(r"Tag length: (\d+) bytes", body).group(1))
        version = int(re.search(r"version number (\d+)", body).group(1))
        tag = get("Tag:")
        assert len(tag) == 2 * tag_len
        out.append((f"RFC 9106 section {name[:-1]}", ["argon2", variant, str(version), str(passes), str(mem), str(lanes),
                                                       get("Password[32]:"), get("Salt[16]:"), get("Secret[8]:"),
                                                       get("Associated data[12]:"), str(tag_len)], tag))
    return out


def hotp(lines):
    secret = ascii_hex("12345678901234567890")
    out = []
    in_table2 = False
    for line in lines:
        if "Count    Hexadecimal    Decimal        HOTP" in line:
            in_table2 = True
            continue
        m = re.match(r"\s+(\d)\s+[0-9a-f]+\s+\d+\s+(\d{6})$", line)
        if in_table2 and m:
            out.append(("RFC 4226 Appendix D", ["hotp", secret, m.group(1), "6"], m.group(2)))
    assert len(out) == 10, len(out)
    return out


def totp(lines):
    secret = ascii_hex("12345678901234567890")  # the SHA-1 seed of Appendix B
    out = []
    for line in lines:
        m = re.match(r"\s+\|\s+(\d+)\s+\|\s+\S+\s+\|\s+([0-9A-F]{16})\s+\|\s+(\d{8})\s+\|\s+SHA1\s+\|", line)
        if m:
            out.append(("RFC 6238 Appendix B", ["hotp", secret, str(int(m.group(2), 16)), "8"], m.group(3)))
    assert len(out) == 6, len(out)
    return out


def base_n(lines):
    out = []
    for line in lines:
        m = re.match(r'\s+(BASE64|BASE32)\("([a-z]*)"\) = "([A-Za-z0-9=]*)"$', line)
        if not m:
            continue
        kind, raw, text = m.groups()
        enc, dec = ("b64std_enc", "b64std_dec") if kind == "BASE64" else ("b32enc", "b32dec")
        out.append((f"RFC 4648 section 10", [enc, ascii_hex(raw)], ascii_hex(text)))
        out.append((f"RFC 4648 section 10", [dec, ascii_hex(text)], ascii_hex(raw)))
    assert len(out) == 28, len(out)
    return out


def main():
    d = sys.argv[1]
    cases = (md5(read(d, 1321)) + crc32c(read(d, 3720)) + blake2b(read(d, 7693)) + scrypt(read(d, 7914)) +
             argon2(read(d, 9106)) + hotp(read(d, 4226)) + totp(read(d, 6238)) + base_n(read(d, 4648)))
    json.dump([{"source": s, "request": r, "expect": e} for s, r, e in cases], sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
