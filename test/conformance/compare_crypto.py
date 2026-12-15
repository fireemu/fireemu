#!/usr/bin/env python3
"""Checks the crypto and encoding primitives (native/crypto) against external test vectors and independent
implementations, through test/conformance/crypto_driver.c.

Spec vectors:
  - NIST CAVP SHA-1/256/512 ShortMsg, LongMsg and Monte (build/external/nist-shs), HMAC.rsp for SHA-1/256/512
    (nist-hmac), AES-256 ECB KeySbox and VarKey with a zero plaintext, which is the first counter block of the
    zero-IV CTR mode the server uses (nist-aes).
  - Wycheproof (build/external/wycheproof): HMAC-SHA1/256/512, PBKDF2-HMAC-SHA1/256/512, RSASSA-PKCS1-v1_5 SHA-256
    verification for 2048 to 8192-bit keys, and signature generation with 2048-bit keys.
  - RFC vectors (crypto-cases/rfc.json, from extract_crypto_rfc_vectors.py).
Independent implementations, on random inputs (seeded):
  - Python hashlib/hmac/zlib/base64 for SHA-1/256/512, MD5 (one-shot and incremental), BLAKE2b, HMAC over the four
    families, PBKDF2, CRC32 and Base64/Base32.
  - The OpenSSL command line for AES-256-CTR, scrypt and Argon2.
  - htpasswd (APR's bcrypt) for bcrypt hashes.
RSA key generation: generated keys have a 2048-bit modulus, d inverts e = 65537 on random messages, no two moduli
share a factor, no factor below 10,000 divides a modulus, and signatures equal an independent RFC 8017 encoding
and verify with OpenSSL.

usage: compare_crypto.py [--random N] [--seed S] [--rsa-keys K]
"""
import argparse
import base64
import glob
import hashlib
import hmac
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXT = os.path.join(ROOT, "build", "external")
DRIVER = os.path.join(ROOT, "build", "conformance", "crypto_driver")


class Driver:
    def __init__(self):
        self.p = subprocess.Popen([DRIVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def __call__(self, *args):
        self.p.stdin.write(" ".join(a if a != "" else "-" for a in args) + "\n")
        return self.p.stdout.readline().strip()

    def batch(self, requests):
        """Runs many requests at once. A thread writes them while this one reads the answers, so neither pipe can fill
        up and block both sides."""
        def feed():
            for r in requests:
                self.p.stdin.write(" ".join(a if a != "" else "-" for a in r) + "\n")
            self.p.stdin.flush()
        writer = threading.Thread(target=feed)
        writer.start()
        out = [self.p.stdout.readline().strip() for _ in requests]
        writer.join()
        return out


class Report:
    def __init__(self):
        self.groups = []
        self.failures = 0

    def check(self, group, requests, expected, show=3):
        got = DRV.batch(requests)
        bad = [(r, e, g) for r, e, g in zip(requests, expected, got) if not match(e, g)]
        self.groups.append((group, len(requests), len(bad)))
        self.failures += len(bad)
        for r, e, g in bad[:show]:
            print(f"  FAIL {group}: {' '.join(x[:40] for x in r)}\n    expected {str(e)[:100]}\n    got      {g[:100]}")


def match(expected, got):
    if isinstance(expected, set):
        return got in expected
    return got == expected


def H(b):
    return b.hex() if b else "-"


# --- NIST CAVP ---

def rsp_records(path):
    """The records of a CAVP .rsp file as dicts, with the current [section] under '_section'."""
    section, rec, out = None, {}, []
    with open(path, encoding="latin-1") as f:
        for line in f:
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if not line or line.startswith("#"):
                if rec:
                    out.append(rec)
                    rec = {}
                continue
            if "=" in line:
                k, v = (x.strip() for x in line.split("=", 1))
                rec[k] = v
                rec["_section"] = section
    if rec:
        out.append(rec)
    return out


def nist_shs():
    d = os.path.join(EXT, "nist-shs")
    for alg, op in (("SHA1", "sha1"), ("SHA256", "sha256"), ("SHA512", "sha512")):
        reqs, exp = [], []
        for kind in ("ShortMsg", "LongMsg"):
            for r in rsp_records(os.path.join(d, f"{alg}{kind}.rsp")):
                if "Len" not in r:
                    continue
                msg = r["Msg"][: int(r["Len"]) // 4]
                reqs.append([op, msg or "-"])
                exp.append(r["MD"])
        REP.check(f"NIST CAVP {alg} Short/LongMsg", reqs, exp)
        # Monte Carlo: MD_i = SHA(MD_{i-3} || MD_{i-2} || MD_{i-1}), 1000 rounds per checkpoint
        recs = rsp_records(os.path.join(d, f"{alg}Monte.rsp"))
        seed = next(r["Seed"] for r in recs if "Seed" in r)
        checkpoints = [r["MD"] for r in recs if "MD" in r]
        bad = 0
        for j, want in enumerate(checkpoints):
            md = [seed, seed, seed]
            for _ in range(1000):
                md = [md[1], md[2], DRV(op, md[0] + md[1] + md[2])]
            seed = md[2]
            bad += seed != want
        REP.groups.append((f"NIST CAVP {alg} Monte", len(checkpoints), bad))
        REP.failures += bad


def nist_hmac():
    fam = {"20": "sha1", "32": "sha256", "64": "sha512"}
    reqs, exp = [], []
    for r in rsp_records(os.path.join(EXT, "nist-hmac", "HMAC.rsp")):
        L = (r.get("_section") or "").replace("L=", "")
        if L not in fam or "Mac" not in r:
            continue
        reqs.append(["hmac", fam[L], r["Key"], r["Msg"]])
        exp.append(r["Mac"].lower())
    got = DRV.batch(reqs)
    bad = 0
    for r, e, g in zip(reqs, exp, got):
        if g[: len(e)] != e:
            bad += 1
            if bad <= 3:
                print(f"  FAIL NIST HMAC: {r[1]} key {r[2][:20]} expected {e} got {g}")
    REP.groups.append(("NIST CAVP HMAC (L=20/32/64)", len(reqs), bad))
    REP.failures += bad


def nist_aes():
    reqs, exp = [], []
    for name in ("ECBKeySbox256.rsp", "ECBVarKey256.rsp"):
        for r in rsp_records(os.path.join(EXT, "nist-aes", name)):
            if r.get("_section") != "ENCRYPT" or "CIPHERTEXT" not in r:
                continue
            assert int(r["PLAINTEXT"], 16) == 0
            # CTR with a zero IV: the first keystream block is AES_K(0^128), XORed onto 16 zero bytes
            reqs.append(["aesctr", r["KEY"], "00" * 16])
            exp.append(r["CIPHERTEXT"].lower())
    REP.check("NIST CAVP AES-256 (KeySbox, VarKey)", reqs, exp)


# --- Wycheproof ---

def wycheproof(name):
    with open(os.path.join(EXT, "wycheproof", "testvectors_v1", name), encoding="utf-8") as f:
        return json.load(f)


def wp_hmac():
    for fam in ("sha1", "sha256", "sha512"):
        reqs, exp = [], []
        for g in wycheproof(f"hmac_{fam}_test.json")["testGroups"]:
            for t in g["tests"]:
                reqs.append(["hmac", fam, t["key"] or "-", t["msg"] or "-"])
                exp.append((t["tag"], t["result"]))
        got = DRV.batch(reqs)
        bad = 0
        for r, (tag, result), g in zip(reqs, exp, got):
            ok = g[: len(tag)] == tag
            if ok != (result == "valid"):
                bad += 1
        REP.groups.append((f"Wycheproof HMAC-{fam.upper()}", len(reqs), bad))
        REP.failures += bad
    # the dedicated SHA-256 and SHA-1 entry points and the verifier
    reqs, exp = [], []
    for g in wycheproof("hmac_sha256_test.json")["testGroups"]:
        for t in g["tests"]:
            if g["tagSize"] == 256:
                reqs.append(["hmacsha256v", t["key"] or "-", t["msg"] or "-", t["tag"]])
                exp.append("true" if t["result"] == "valid" else "false")
    REP.check("Wycheproof HMAC-SHA256 (femu_hmac_sha256_verify)", reqs, exp)


def wp_pbkdf2():
    for fam in ("sha1", "sha256", "sha512"):
        reqs, exp = [], []
        for g in wycheproof(f"pbkdf2_hmac{fam}_test.json")["testGroups"]:
            for t in g["tests"]:
                if t["iterationCount"] > 100000 or t["dkLen"] > 1 << 16:
                    continue
                reqs.append(["pbkdf2", fam, t["password"] or "-", t["salt"] or "-", str(t["iterationCount"]),
                             str(t["dkLen"])])
                exp.append(t["dk"] if t["result"] == "valid" else {"refused"})
        REP.check(f"Wycheproof PBKDF2-HMAC-{fam.upper()}", reqs, exp)


def wp_rsa():
    reqs, exp = [], []
    for bits in (2048, 3072, 4096, 8192):
        for g in wycheproof(f"rsa_signature_{bits}_sha256_test.json")["testGroups"]:
            # the server takes minimal big-endian numbers; Wycheproof writes them as DER integers (a 00 sign byte)
            n, e = (re.sub("^(00)+", "", x) for x in (g["publicKey"]["modulus"], g["publicKey"]["publicExponent"]))
            for t in g["tests"]:
                reqs.append(["rsaverify", n, e, t["msg"] or "-", t["sig"] or "-"])
                exp.append({"true"} if t["result"] == "valid" else {"false"} if t["result"] == "invalid"
                           else {"true", "false"})
    REP.check("Wycheproof RSASSA-PKCS1-v1_5 SHA-256 verify (2048-8192)", reqs, exp)
    reqs, exp = [], []
    for g in wycheproof("rsa_pkcs1_2048_sig_gen_test.json")["testGroups"]:
        if g["sha"] != "SHA-256":
            continue
        k = g["privateKey"]
        for t in g["tests"]:
            if t["result"] == "valid":
                reqs.append(["rsasign", k["modulus"], k["privateExponent"], t["msg"] or "-"])
                exp.append(t["sig"])
    REP.check("Wycheproof RSASSA-PKCS1-v1_5 SHA-256 sign (2048)", reqs, exp)


# --- RFC vectors ---

def rfc():
    with open(os.path.join(ROOT, "test", "conformance", "crypto-cases", "rfc.json"), encoding="utf-8") as f:
        cases = json.load(f)
    by_source = {}
    for c in cases:
        by_source.setdefault(c["source"].split(" ")[0] + " " + c["source"].split(" ")[1], []).append(c)
    for src, cs in sorted(by_source.items()):
        REP.check(src, [c["request"] for c in cs], [expected_rfc(c) for c in cs])


MAX_WORK_BYTES = 128 << 20  # FEMU_PWHASH_MAX_WORK_BYTES


def expected_rfc(case):
    r = case["request"]
    # scrypt needs 128 * r * N bytes for V; above the server's work memory bound it refuses (femu_pwhash.h)
    if r[0] == "scrypt" and 128 * int(r[4]) * (1 << int(r[3])) > MAX_WORK_BYTES:
        return "refused"
    return case["expect"]


# --- independent implementations, random inputs ---

def lengths(rng, n):
    """Lengths around the block and padding boundaries of the hashes, then random ones."""
    fixed = [0, 1, 3, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 191, 192, 255, 256, 1000, 4096]
    return fixed + [rng.randrange(0, 3000) for _ in range(max(0, n - len(fixed)))]


def random_hashes(rng, n):
    reqs, exp = [], []
    for ln in lengths(rng, n):
        data = rng.randbytes(ln)
        for op, fn in (("sha1", hashlib.sha1), ("sha256", hashlib.sha256), ("sha512", hashlib.sha512),
                       ("md5", hashlib.md5)):
            reqs.append([op, H(data)])
            exp.append(fn(data).hexdigest())
        chunk = rng.choice([1, 3, 63, 64, 65, 1000])
        reqs.append(["sha256s", str(chunk), H(data)])
        exp.append(hashlib.sha256(data).hexdigest())
        reqs.append(["md5s", str(chunk), H(data)])
        exp.append(hashlib.md5(data).hexdigest())
        size = rng.randint(1, 64)
        reqs.append(["blake2b", str(size), H(data)])
        exp.append(hashlib.blake2b(data, digest_size=size).hexdigest())
        reqs.append(["crc32", H(data)])
        exp.append(f"{zlib.crc32(data):08x}")
    REP.check("random: SHA-1/256/512, MD5, BLAKE2b, CRC32 vs Python", reqs, exp)


def random_hmac_pbkdf2(rng, n):
    reqs, exp = [], []
    for _ in range(n):
        fam = rng.choice(["md5", "sha1", "sha256", "sha512"])
        key = rng.randbytes(rng.choice([0, 1, 16, 63, 64, 65, 127, 128, 129, 200]))
        msg = rng.randbytes(rng.randrange(0, 600))
        reqs.append(["hmac", fam, H(key), H(msg)])
        exp.append(hmac.new(key, msg, fam).hexdigest())
        if fam == "sha256":
            reqs.append(["hmacsha256", H(key), H(msg)])
            exp.append(hmac.new(key, msg, fam).hexdigest())
        if fam == "sha1":
            reqs.append(["hmacsha1", H(key), H(msg)])
            exp.append(hmac.new(key, msg, fam).hexdigest())
        rounds = rng.randint(1, 50)
        dklen = rng.choice([1, 16, 20, 32, 33, 64, 65, 100])
        salt = rng.randbytes(rng.randrange(0, 40))
        reqs.append(["pbkdf2", fam, H(key), H(salt), str(rounds), str(dklen)])
        exp.append(hashlib.pbkdf2_hmac(fam, key, salt, rounds, dklen).hex())
    REP.check("random: HMAC and PBKDF2 (MD5/SHA-1/256/512) vs Python", reqs, exp)


def random_base_n(rng, n):
    reqs, exp = [], []
    for ln in list(range(0, 12)) + [rng.randrange(0, 200) for _ in range(n)]:
        data = rng.randbytes(ln)
        std = base64.b64encode(data)
        url = base64.urlsafe_b64encode(data).rstrip(b"=")
        b32 = base64.b32encode(data)
        for req, want in ((["b64std_enc", H(data)], H(std)), (["b64std_dec", H(std)], H(data)),
                          (["b64url_enc", H(data)], H(url)), (["b64url_dec", H(url)], H(data)),
                          (["b32enc", H(data)], H(b32)), (["b32dec", H(b32)], H(data))):
            reqs.append(req)
            exp.append(want)
    REP.check("random: Base64 (standard, URL-safe) and Base32 vs Python", reqs, exp)


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def random_openssl(rng, n):
    reqs, exp = [], []
    for ln in [0, 1, 15, 16, 17, 31, 32, 33, 4095, 4096, 4097] + [rng.randrange(0, 3000) for _ in range(n)]:
        key = rng.randbytes(32)
        data = rng.randbytes(ln)
        reqs.append(["aesctr", key.hex(), H(data)])
        exp.append(H(openssl("enc", "-aes-256-ctr", "-K", key.hex(), "-iv", "00" * 16, "-nosalt", data=data)))
    REP.check("random: AES-256-CTR (zero IV) vs OpenSSL", reqs, exp)
    reqs, exp = [], []
    for _ in range(max(4, n // 4)):
        pw, salt = rng.randbytes(rng.randrange(0, 20)), rng.randbytes(rng.randrange(0, 20))
        log_n, r, p, dklen = rng.randint(1, 10), rng.randint(1, 8), rng.randint(1, 3), rng.choice([1, 16, 32, 64, 65])
        reqs.append(["scrypt", H(pw), H(salt), str(log_n), str(r), str(p), str(dklen)])
        exp.append(openssl("kdf", "-keylen", str(dklen), "-kdfopt", f"hexpass:{pw.hex()}", "-kdfopt",
                           f"hexsalt:{salt.hex()}", "-kdfopt", f"n:{1 << log_n}", "-kdfopt", f"r:{r}", "-kdfopt",
                           f"p:{p}", "-binary", "SCRYPT").hex())
    REP.check("random: scrypt vs OpenSSL", reqs, exp)
    reqs, exp = [], []
    for _ in range(max(6, n // 4)):
        variant = rng.choice(["d", "i", "id"])
        lanes = rng.randint(1, 4)
        mem = rng.randint(8 * lanes, 256)
        t = rng.randint(1, 3)
        pw, salt = rng.randbytes(rng.randrange(0, 20)), rng.randbytes(rng.randrange(8, 24))
        secret, ad = rng.randbytes(rng.choice([0, 8])), rng.randbytes(rng.choice([0, 12]))
        tag = rng.choice([4, 16, 32, 64, 65])
        reqs.append(["argon2", variant, "19", str(t), str(mem), str(lanes), H(pw), H(salt), H(secret), H(ad), str(tag)])
        opts = ["-kdfopt", f"hexpass:{pw.hex()}", "-kdfopt", f"hexsalt:{salt.hex()}", "-kdfopt", f"iter:{t}",
                "-kdfopt", f"memcost:{mem}", "-kdfopt", f"lanes:{lanes}", "-kdfopt", "threads:1"]
        if secret:
            opts += ["-kdfopt", f"hexsecret:{secret.hex()}"]
        if ad:
            opts += ["-kdfopt", f"hexad:{ad.hex()}"]
        exp.append(openssl("kdf", "-keylen", str(tag), *opts, "-binary", f"ARGON2{variant.upper()}").hex())
    REP.check("random: Argon2d/i/id vs OpenSSL", reqs, exp)


def random_bcrypt(rng, n):
    htpasswd = shutil.which("htpasswd")
    if htpasswd is None:
        REP.groups.append(("random: bcrypt vs htpasswd (skipped: no htpasswd)", 0, 0))
        return
    reqs, exp = [], []
    for _ in range(n):
        pw = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789!#%") for _ in range(rng.randint(1, 40)))
        line = subprocess.run([htpasswd, "-nbB", "-C", "4", "u", pw], capture_output=True, text=True,
                              check=True).stdout.strip()
        hashed = line.split(":", 1)[1]
        reqs.append(["bcrypt", pw.encode().hex(), hashed.encode().hex()])
        exp.append("true")
        reqs.append(["bcrypt", (pw + "x").encode().hex(), hashed.encode().hex()])
        exp.append("false")
    REP.check("random: bcrypt verify vs htpasswd (APR)", reqs, exp)


# --- RSA key generation ---

def emsa_pkcs1_sha256(msg, k):
    """RFC 8017 9.2 EMSA-PKCS1-v1_5 with SHA-256, written independently of the server."""
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(msg).digest()
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def der_len(n):
    return bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def der(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def der_int(x):
    b = x.to_bytes((x.bit_length() + 8) // 8, "big")
    return der(0x02, b)


def spki(n, e):
    rsa_key = der(0x30, der_int(n) + der_int(e))
    alg = der(0x30, bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
    return der(0x30, alg + der(0x03, b"\x00" + rsa_key))


def rsa_keygen(rng, keys):
    small_primes = [p for p in range(3, 10000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]
    moduli, bad, checks = [], 0, 0
    with tempfile.TemporaryDirectory(prefix="crypto-rsa-") as tmp:
        for i in range(keys):
            n_hex, d_hex = DRV("rsagen").split()
            n, d = int(n_hex, 16), int(d_hex, 16)
            problems = []
            if n.bit_length() != 2048:
                problems.append(f"modulus has {n.bit_length()} bits")
            if any(n % p == 0 for p in small_primes) or n % 2 == 0:
                problems.append("small factor")
            if math.isqrt(n) ** 2 == n:
                problems.append("square")
            for _ in range(3):
                m = rng.randrange(2, n - 1)
                if pow(pow(m, 65537, n), d, n) != m:
                    problems.append("d does not invert e")
                    break
            for other in moduli:
                if math.gcd(n, other) != 1:
                    problems.append("shares a factor with an earlier modulus")
            moduli.append(n)
            msg = rng.randbytes(rng.randrange(0, 100))
            sig = DRV("rsasign", f"{n:0512x}", f"{d:0512x}", H(msg))
            want = pow(int.from_bytes(emsa_pkcs1_sha256(msg, 256), "big"), d, n).to_bytes(256, "big").hex()
            if sig != want:
                problems.append("signature differs from the RFC 8017 encoding")
            pub, sig_file, msg_file = (os.path.join(tmp, f"{x}{i}") for x in ("pub", "sig", "msg"))
            with open(pub + ".der", "wb") as f:
                f.write(spki(n, 65537))
            with open(sig_file, "wb") as f:
                f.write(bytes.fromhex(sig))
            with open(msg_file, "wb") as f:
                f.write(msg)
            v = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub + ".der", "-keyform", "DER",
                                "-signature", sig_file, msg_file], capture_output=True, text=True)
            if v.returncode != 0 or "Verified OK" not in v.stdout:
                problems.append("OpenSSL does not verify the signature")
            if DRV("rsaverify", f"{n:0512x}", "010001", H(msg), sig) != "true":
                problems.append("own verifier refuses the signature")
            checks += 1
            if problems:
                bad += 1
                print(f"  FAIL RSA key {i}: {', '.join(problems)}")
    REP.groups.append((f"RSA-2048 key generation ({keys} keys: size, small factors, d*e, shared factors, "
                       "sign vs RFC 8017, verify with OpenSSL)", checks, bad))
    REP.failures += bad


def refusal_classification():
    """Verify the three refusal categories separately: spec_rejection, memory_limit, product_policy."""
    categories = {"spec_rejection": [], "memory_limit": [], "product_policy": []}

    # 1. Spec rejections (RFC 8018, 7914, 9106, 4648, 8017 domain / syntax errors).
    n_2048_even = "80" + "00" * 255  # 2048-bit even modulus (violates RFC 8017)
    n_2048_odd = "80" + "00" * 254 + "01"
    categories["spec_rejection"] = [
        (["pbkdf2", "sha256", "61", "62", "0", "32"], "refused"),
        (["pbkdf2", "sha256", "61", "62", "1", "0"], "refused"),
        (["scrypt", "61", "62", "4", "0", "1", "32"], "refused"),
        (["scrypt", "61", "62", "4", "1", "0", "32"], "refused"),
        (["scrypt", "61", "62", "4", "1", "1", "0"], "refused"),
        (["scrypt", "61", "62", "16", "1", "1", "32"], "refused"),  # log_n >= 16 * r
        (["scrypt", "61", "62", "4", "1024", "1048576", "32"], "refused"),  # r * p >= 2^30
        (["argon2", "id", "17", "1", "32", "1", "61", "0102030405060708", "-", "-", "32"], "refused"),  # bad version
        (["argon2", "id", "19", "0", "32", "1", "61", "0102030405060708", "-", "-", "32"], "refused"),  # t = 0
        (["argon2", "id", "19", "1", "32", "0", "61", "0102030405060708", "-", "-", "32"], "refused"),  # p = 0
        (["argon2", "id", "19", "1", "4", "1", "61", "0102030405060708", "-", "-", "32"], "refused"),  # m < 8*p
        (["argon2", "id", "19", "1", "32", "1", "61", "01020304050607", "-", "-", "32"], "refused"),  # salt < 8 B
        (["argon2", "id", "19", "1", "32", "1", "61", "0102030405060708", "-", "-", "3"], "refused"),  # out < 4 B
        (["b64url_dec", b"A".hex()], "refused"),  # len % 4 == 1
        (["b64url_dec", b"AB+D".hex()], "refused"),  # non-url alphabet
        (["b64url_dec", b"YQ==".hex()], "refused"),  # padding in unpadded base64url
        (["b64url_dec", b"e31".hex()], "refused"),  # nonzero trailing bits under strict decode
        (["b64std_dec", b"A===".hex()], "refused"),  # invalid padding
        (["b32dec", b"mzxw6===".hex()], "refused"),  # lowercase rejected by RFC 4648 base32 decoder
        (["rsakey", n_2048_even, "010001"], "refused"),  # even modulus
        (["rsakey", n_2048_odd, "02"], "refused"),  # even exponent
        (["rsakey", n_2048_odd, "01"], "refused"),  # e < 3
        (["rsakey", n_2048_odd, n_2048_odd], "refused"),  # e >= n
    ]

    # 2. Implementation memory limits (valid spec parameters above FEMU_PWHASH_MAX_WORK_BYTES / FEMU_RSA_MAX_BYTES).
    n_8200_odd = "80" + "00" * 1023 + "01"  # 1025 bytes > FEMU_RSA_MAX_BYTES (1024)
    categories["memory_limit"] = [
        (["scrypt", "706c656173656c65746d65696e", "536f6469756d43686c6f72696465", "20", "8", "1", "64"], "refused"),  # RFC 7914 #4 (1 GiB)
        (["scrypt", "61", "62", "17", "8", "1", "32"], "refused"),  # V=128 MiB + B + 2*chunk > 128 MiB
        (["scrypt", "61", "62", "10", "8", "131072", "32"], "refused"),  # B=128 MiB > 128 MiB total
        (["argon2", "id", "19", "1", "131073", "1", "61", "0102030405060708", "-", "-", "32"], "refused"),  # > 128 MiB
        (["rsakey", n_8200_odd, "010001"], "refused"),  # > 8192-bit stack limb cap
    ]

    # 3. Product policy limits (valid spec & within primitive memory cap, refused by emulator/Firebase import policy).
    def pw(opts, stored=b"x" * 32):
        return ["pwhash_bounds", json.dumps(opts, separators=(",", ":")).encode().hex(), H(stored)]

    n_1024_odd = "80" + "00" * 126 + "01"  # 1024-bit RSA: mathematically valid, below 2048-bit product policy
    categories["product_policy"] = [
        (["rsakey", n_1024_odd, "010001"], "refused"),
        (["rsakey", n_2048_odd, "010001"], "ok"),
        (pw({"hashAlgorithm": "PBKDF2_SHA256", "rounds": 120000}), "ok"),
        (pw({"hashAlgorithm": "PBKDF2_SHA256", "rounds": 120001}), "spec_err INVALID_HASH_ROUNDS"),
        (pw({"hashAlgorithm": "PBKDF2_SHA256", "rounds": 10}, b"x" * 129), "bounds_refused"),
        (pw({"hashAlgorithm": "ARGON2", "argon2Parameters": {
            "memoryCostKib": 32768, "iterations": 1, "parallelism": 1, "hashLengthBytes": 32, "hashType": "ARGON2_ID"}}), "ok"),
        (pw({"hashAlgorithm": "ARGON2", "argon2Parameters": {
            "memoryCostKib": 32769, "iterations": 1, "parallelism": 1, "hashLengthBytes": 32, "hashType": "ARGON2_ID"}}),
         "spec_err INVALID_ARGON2_MEMORY_COST"),
        (pw({"hashAlgorithm": "ARGON2", "argon2Parameters": {
            "memoryCostKib": 32, "iterations": 17, "parallelism": 1, "hashLengthBytes": 32, "hashType": "ARGON2_ID"}}),
         "spec_err INVALID_ARGON2_ITERATIONS"),
        (pw({"hashAlgorithm": "BCRYPT"}, b"$2b$16$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"), "ok"),
        (pw({"hashAlgorithm": "BCRYPT"}, b"$2b$17$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"), "bounds_refused"),
        (pw({"hashAlgorithm": "STANDARD_SCRYPT", "cpuMemCost": 32768, "blockSize": 8, "parallelization": 1, "dkLen": 32}), "ok"),
        (pw({"hashAlgorithm": "STANDARD_SCRYPT", "cpuMemCost": 65536, "blockSize": 8, "parallelization": 1, "dkLen": 32}),
         "spec_err INVALID_HASH_PARAMETER"),
        (pw({"hashAlgorithm": "PBKDF2_SHA512", "rounds": 10}), "spec_err INVALID_HASH_ALGORITHM"),
    ]

    summary = {}
    failures = 0
    for cat, items in categories.items():
        reqs = [r for r, _ in items]
        exps = [e for _, e in items]
        got = DRV.batch(reqs)
        bad = [(r, e, g) for r, e, g in zip(reqs, exps, got) if not match(e, g)]
        summary[cat] = (len(items), len(bad))
        failures += len(bad)
        for r, e, g in bad[:5]:
            print(f"  FAIL refusal-{cat}: {' '.join(x[:40] for x in r)}\n    expected {e}\n    got      {g}")
    return summary, failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--random", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--rsa-keys", type=int, default=12)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    global DRV, REP
    DRV, REP = Driver(), Report()
    nist_shs()
    nist_hmac()
    nist_aes()
    wp_hmac()
    wp_pbkdf2()
    wp_rsa()
    rfc()
    random_hashes(rng, args.random)
    random_hmac_pbkdf2(rng, args.random)
    random_base_n(rng, args.random)
    random_openssl(rng, max(8, args.random // 10))
    random_bcrypt(rng, max(4, args.random // 20))
    rsa_keygen(rng, args.rsa_keys)
    refusals, refusal_failures = refusal_classification()
    total = 0
    for group, count, bad in REP.groups:
        total += count
        print(f"{'ok ' if bad == 0 else 'BAD'} {count:7} {bad:5}  {group}")
    print(
        "refusal categories: "
        + " ".join(f"{cat}={cnt}(bad={bad})" for cat, (cnt, bad) in refusals.items())
        + f" (rfc7914_memory_limit=1)"
    )
    total_failures = REP.failures + refusal_failures
    print(f"{total} checks, {total_failures} failures")
    return 1 if total_failures else 0


if __name__ == "__main__":
    sys.exit(main())
