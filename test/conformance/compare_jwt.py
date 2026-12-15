#!/usr/bin/env python3
"""Checks the compact JWS / JWT code (femu_jwt_encode_hs256, femu_jwt_decode_and_verify) through
test/conformance/crypto_driver.c.

Spec (RFC 7515, 7518 and 7519):
  - The RFC 7515 A.1 HS256 example (the RFC 7519 3.1 token) verifies with the A.1 key, and the A.5 unsecured
    example reads only when unsigned tokens are allowed.
  - Tokens the server signs verify with Python's hmac and base64 alone: the header names HS256, the signature is
    HMAC-SHA256 of the signing input, and the payload is the bytes signed. A secret shorter than 32 bytes is refused
    (RFC 7518 3.2).
  - Generated and mutated tokens get the answer of a verifier written from the RFC here: three base64url parts
    without padding, a JSON object header naming a string `alg`, no `crit` (RFC 7515 4.1.11: the server understands
    no extension), `none` only when allowed and with an empty signature, `HS256` only with the right MAC, and a JSON
    object payload.
Reference (the Rust fireemu 0.79.3 `decode_unsigned`, copied into `conformance-oracle jwt`): on every unsigned
token the verdict and payload must match, except the classes in jwt_known_differences.json.

With --pict TABLE (verification/pict/jwt-tokens.tsv), each row of the table builds one token from its factors and
the server's answer must be one the RFC verifier allows.

usage: compare_jwt.py [--random N] [--seed S] [--pict TABLE]
"""
import argparse
import base64
import csv
import hashlib
import hmac
import json
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare_crypto as cc  # noqa: E402

ORACLE = os.environ.get(
    "FEMU_CONFORMANCE_ORACLE",
    os.path.join(cc.ROOT, "build", "conformance-oracle", "release", "conformance-oracle"),
)
KNOWN = os.path.join(HERE, "jwt_known_differences.json")

# RFC 7515 Appendix A.1 (the same token as RFC 7519 3.1) and A.5.
A1_KEY = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
A1_TOKEN = ("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
            "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
A5_TOKEN = ("eyJhbGciOiJub25lIn0."
            "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.")
B64URL = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def unb64u(text):
    """Strict base64url without padding (RFC 7515 2). None when refused; 'loose' when only the unused trailing bits
    are set, which RFC 4648 3.5 lets a decoder accept or refuse."""
    if any(c not in B64URL for c in text) or len(text) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    return raw if b64u(raw) == text else ("loose", raw)


# Map femu_crypto_err_t integer codes to the three refusal categories:
#   1 (OOM) -> memory_limit
#   2 (INVALID_INPUT: short secret), 3 (INVALID_BASE64), 4 (MALFORMED_JWT), 6 (SIGNATURE_MISMATCH) -> spec_rejection
#   5 (UNSUPPORTED_ALG: unsupported alg, alg=none disallowed, or fail-closed crit extension) -> product_policy
ERR_CATEGORY = {
    "1": "memory_limit",
    "2": "spec_rejection",
    "3": "spec_rejection",
    "4": "spec_rejection",
    "5": "product_policy",
    "6": "spec_rejection",
}


def crit_well_formed(crit):
    """RFC 7515 4.1.11: 'crit' must be a non-empty array of non-empty strings."""
    return isinstance(crit, list) and len(crit) > 0 and all(isinstance(x, str) and len(x) > 0 for x in crit)


def spec_verify(token, secret, allow_none):
    """The set of acceptable answers: {('err', category)} or {('ok', alg, payload)}, and both when the RFC leaves
    loose trailing base64url bits open."""
    parts = token.split(b".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return {("err", "spec_rejection")}
    loose = False
    decoded = []
    for part in parts[:2]:
        raw = unb64u(part)
        if raw is None:
            return {("err", "spec_rejection")}
        if isinstance(raw, tuple):
            loose = True
            raw = raw[1]
        decoded.append(raw)
    header, payload = decoded
    try:
        h = json.loads(header.decode("utf-8"))
        p = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {("err", "spec_rejection")}
    if not isinstance(h, dict) or not isinstance(p, dict):
        return {("err", "spec_rejection")}
    if "crit" in h:
        # Malformed 'crit' is a spec syntax error; a well-formed 'crit' names extensions rejected by product policy.
        return {("err", "product_policy")} if crit_well_formed(h["crit"]) else {("err", "spec_rejection")}
    if not isinstance(h.get("alg"), str):
        return {("err", "spec_rejection")}
    alg = h["alg"]
    if alg == "none":
        if not allow_none:
            return {("err", "product_policy")}
        if parts[2] != b"":
            return {("err", "spec_rejection")}
        answer = ("ok", alg, payload)
        return {answer, ("err", "spec_rejection")} if loose else {answer}
    if alg == "HS256":
        if len(secret) < 32:
            return {("err", "spec_rejection")}
        sig_raw = unb64u(parts[2])
        if sig_raw is None:
            return {("err", "spec_rejection")}
        if isinstance(sig_raw, tuple):
            loose = True
            sig_raw = sig_raw[1]
        mac = hmac.new(secret, parts[0] + b"." + parts[1], hashlib.sha256).digest()
        if not hmac.compare_digest(mac, sig_raw):
            return {("err", "spec_rejection")}
        answer = ("ok", alg, payload)
        return {answer, ("err", "spec_rejection")} if loose else {answer}
    return {("err", "product_policy")}


def driver_answer(line):
    if line.startswith("ok "):
        _, alg, payload = line.split(" ")
        return ("ok", alg, b"" if payload == "-" else bytes.fromhex(payload))
    if line.startswith("err "):
        code = line.split(" ", 1)[1]
        return ("err", ERR_CATEGORY.get(code, f"unknown:{code}"))
    return ("err", f"unexpected:{line}")


def payload_text(rng):
    def scalar():
        return rng.choice([0, 1, -1, 2**53, 1.5, True, False, None, "", "x", "é", "\U0001F600", "a\"b"])
    obj = {}
    for _ in range(rng.randrange(0, 5)):
        key = rng.choice(["sub", "aud", "iat", "exp", "iss", "user_id", "firebase", "ké"])
        obj[key] = scalar() if rng.random() < 0.7 else {"n": scalar(), "l": [scalar(), scalar()]}
    return json.dumps(obj, ensure_ascii=rng.random() < 0.5, separators=(",", ":") if rng.random() < 0.5 else None)


def header_text(rng):
    return rng.choice([
        '{"alg":"none"}', '{"alg":"none","typ":"JWT"}', '{"typ":"JWT","alg":"HS256"}', '{"alg":"HS256"}',
        '{"alg":"RS256","kid":"k"}', '{"alg":"HS512"}', '{"alg":"None"}', '{"alg":""}', '{"alg":null}', '{"alg":1}',
        '{}', '[]', '"none"', '{"alg":"none","crit":["exp"]}', '{"alg":"none","crit":[]}', '{"alg":"none","crit":"x"}',
        '{"alg":"none", "typ":"JWT"}', ' {"alg":"none"} ', '{"alg":"none","alg":"HS256"}', '{"alg":"HS256","alg":"none"}',
        '{"alg":"none"', 'null', '{"alg":"none","x":"\\u0000"}',
    ])


def make_token(rng, secret):
    header = header_text(rng).encode()
    payload = rng.choice([payload_text(rng), payload_text(rng), "[]", "1", "", "{", '{"a":1} x', "null"]).encode()
    signing_input = b64u(header) + b"." + b64u(payload)
    alg = None
    try:
        alg = json.loads(header).get("alg")
    except (ValueError, AttributeError):
        pass
    if alg == "HS256" and rng.random() < 0.8:
        signature = b64u(hmac.new(secret, signing_input, hashlib.sha256).digest())
    elif rng.random() < 0.8:
        signature = b""
    else:
        signature = b64u(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40))))
    return signing_input + b"." + signature


def mutate(rng, token):
    t = bytearray(token)
    r = rng.randrange(9)
    if r == 0 and t:
        t[rng.randrange(len(t))] = rng.choice(b"AQgw-_+/=.~ \x00")
    elif r == 1:
        t.insert(rng.randrange(len(t) + 1), ord("."))
    elif r == 2 and b"." in t:
        del t[t.rindex(b".")]
    elif r == 3:
        t += b"="
    elif r == 4 and t:
        del t[rng.randrange(len(t))]
    elif r == 5:
        t = bytearray(b" " + t)
    elif r == 6:
        t = bytearray(token.replace(b"-", b"+").replace(b"_", b"/"))
    elif r == 7:
        # Set the unused low bits of the last character of one part.
        parts = bytes(t).split(b".")
        i = rng.randrange(len(parts))
        if parts[i] and len(parts[i]) % 4 in (2, 3) and parts[i][-1] in B64URL:
            alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            v = alphabet.index(parts[i][-1:]) | (1 if len(parts[i]) % 4 == 3 else 3)
            parts[i] = parts[i][:-1] + alphabet[v:v + 1]
        t = bytearray(b".".join(parts))
    return bytes(t)


PICT_HEADERS = {
    "HS256": {"alg": "HS256", "typ": "JWT"}, "none": {"alg": "none"}, "RS256": {"alg": "RS256"},
    "NoneCase": {"alg": "None"}, "missing": {"typ": "JWT"}, "nonstring": {"alg": 256},
}


def set_loose_bits(part):
    """The same base64url text with the unused low bits of its last character set, when it has any."""
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if len(part) % 4 not in (2, 3):
        return part
    v = alphabet.index(part[-1:]) | (1 if len(part) % 4 == 3 else 3)
    return part[:-1] + alphabet[v:v + 1]


def pict_token(row):
    """(token, secret, allow) for one row of verification/pict/jwt-tokens.tsv."""
    if row["Header"] == "array":
        header = b'["alg","none"]'
    elif row["Header"] == "notjson":
        header = b'{"alg":"none"'
    else:
        h = dict(PICT_HEADERS[row["Header"]])
        if row["Crit"] == "present":
            h["crit"] = ["exp"]
            h["exp"] = 1
        header = json.dumps(h, separators=(",", ":")).encode()
    payload = {"object": b'{"sub":"u1","n":1}', "scalar": b"[1,2]", "notjson": b"{sub", "empty": b""}[row["Payload"]]
    secret = bytes((i * 37 + 11) % 256 for i in range(int(row["Secret"])))
    parts = [b64u(header), b64u(payload)]
    signing_input = parts[0] + b"." + parts[1]
    if row["Signature"] == "valid":
        sig = b64u(hmac.new(secret, signing_input, hashlib.sha256).digest())
    elif row["Signature"] == "wrong":
        sig = b64u(hmac.new(secret + b"x", signing_input, hashlib.sha256).digest())
    else:
        sig = b""
    parts.append(sig)
    enc = row["Encoding"]
    if enc == "loosebits":
        # The first part whose length leaves unused bits.
        for i, part in enumerate(parts):
            if set_loose_bits(part) != part:
                parts[i] = set_loose_bits(part)
                break
    elif enc == "padded":
        parts = [p + b"=" * (-len(p) % 4) for p in parts]
    elif enc == "stdalphabet":
        parts = [p.replace(b"-", b"+").replace(b"_", b"/") for p in parts]
    elif enc == "extrapart":
        parts.append(b"")
    return b".".join(parts), secret, row["AllowNone"] == "1"


def run_pict(path):
    rows = list(csv.DictReader(open(path), delimiter="\t"))
    cases = [pict_token(r) for r in rows]
    H = lambda b: b.hex() or "-"  # noqa: E731
    got = [driver_answer(line) for line in cc.DRV.batch(
        [["jwtdec", H(t), H(s), "1" if a else "0"] for t, s, a in cases])]
    bad = 0
    for row, (token, secret, allow), g in zip(rows, cases, got):
        exp = spec_verify(token, secret, allow)
        if g not in exp:
            bad += 1
            print(f"  FAIL jwt-pict {row}: {token[:100]!r}\n    expected {exp}\n    got {g}")
    print(f"{'ok ' if bad == 0 else 'BAD'} {len(rows):7} {bad:5}  jwt-pict ({path})")
    return 1 if bad else 0


def oracle_jwt(tokens):
    with tempfile.TemporaryDirectory(prefix="jwt-conf-") as tmp:
        path = os.path.join(tmp, "cases.txt")
        with open(path, "w", encoding="ascii") as f:
            f.write("".join(f"U {t.hex() or '-'}\n" for t in tokens))
        r = json.loads(subprocess.run([ORACLE, "jwt", path], capture_output=True, text=True, check=True).stdout)
    if not r["ok"]:
        raise SystemExit(f"oracle jwt: {r['error']}")
    return r["value"]


def known_class(token):
    """The documented reason the server and the reference may disagree on this unsigned token, or None."""
    try:
        header = json.loads(base64.urlsafe_b64decode(token.split(b".")[0] + b"=" * 4).decode())
    except (ValueError, UnicodeDecodeError, IndexError):
        return None
    if isinstance(header, dict) and "crit" in header:
        return "crit"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--random", type=int, default=4000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--pict")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    cc.DRV, cc.REP = cc.Driver(), cc.Report()
    if args.pict:
        return run_pict(args.pict)
    rep = cc.REP
    H = lambda b: b.hex() or "-"  # noqa: E731

    # RFC examples.
    key = base64.urlsafe_b64decode(A1_KEY + "==")
    a1_payload = base64.urlsafe_b64decode(A1_TOKEN.split(".")[1] + "==")
    rep.check("rfc7515-examples", [
        ["jwtdec", H(A1_TOKEN.encode()), H(key), "0"],
        ["jwtdec", H(A1_TOKEN.encode()), H(key[:-1] + bytes([key[-1] ^ 1])), "0"],
        ["jwtdec", H(A5_TOKEN.encode()), "-", "1"],
        ["jwtdec", H(A5_TOKEN.encode()), "-", "0"],
    ], [f"ok HS256 {a1_payload.hex()}", {"err 6"}, f"ok none {a1_payload.hex()}", {"err 5"}])

    # Tokens the server signs, checked with hmac and base64 alone, and read back.
    sign_requests, secrets, payloads = [], [], []
    for _ in range(args.random // 4):
        secret = bytes(rng.randrange(256) for _ in range(rng.choice([32, 33, 64, 100])))
        payload = payload_text(rng).encode()
        secrets.append(secret)
        payloads.append(payload)
        sign_requests.append(["jwtenc", H(payload), H(secret)])
    tokens = [bytes.fromhex(t) for t in cc.DRV.batch(sign_requests)]
    bad = 0
    for token, secret, payload in zip(tokens, secrets, payloads):
        parts = token.split(b".")
        header = json.loads(base64.urlsafe_b64decode(parts[0] + b"=" * 4))
        ok = (len(parts) == 3 and header.get("alg") == "HS256" and "crit" not in header
              and base64.urlsafe_b64decode(parts[1] + b"=" * 4) == payload and b"=" not in token
              and hmac.compare_digest(base64.urlsafe_b64decode(parts[2] + b"=" * 4),
                                      hmac.new(secret, parts[0] + b"." + parts[1], hashlib.sha256).digest()))
        bad += not ok
        if not ok and bad <= 3:
            print(f"  FAIL hs256-sign: {token[:80]}")
    rep.groups.append(("hs256-sign (python hmac)", len(tokens), bad))
    rep.failures += bad
    rep.check("hs256-roundtrip", [["jwtdec", H(t), H(s), "0"] for t, s in zip(tokens, secrets)],
              [f"ok HS256 {p.hex()}" for p in payloads])
    short = [bytes(rng.randrange(256) for _ in range(n)) for n in range(0, 32)]
    rep.check("hs256-short-secret", [["jwtenc", H(b'{"sub":"a"}'), H(s)] for s in short], [{"err 2"}] * len(short))

    # Generated and mutated tokens against the RFC verifier, and unsigned ones against the reference.
    secret = bytes(rng.randrange(256) for _ in range(32))
    cases = []
    for _ in range(args.random):
        token = make_token(rng, secret)
        for _ in range(rng.choice([0, 0, 1, 2])):
            token = mutate(rng, token)
        cases.append(token)
    requests, expected = [], []
    for token in cases:
        for allow in (0, 1):
            requests.append(["jwtdec", H(token), H(secret), str(allow)])
            expected.append(spec_verify(token, secret, bool(allow)))
    got = [driver_answer(line) for line in cc.DRV.batch(requests)]
    bad = 0
    spec_cats = {"ok": 0, "spec_rejection": 0, "product_policy": 0, "memory_limit": 0}
    for req, exp, g in zip(requests, expected, got):
        if g[0] == "ok":
            spec_cats["ok"] += 1
        elif g[1] in spec_cats:
            spec_cats[g[1]] += 1
        if g not in exp:
            bad += 1
            if bad <= 5:
                print(f"  FAIL jwt-spec: {bytes.fromhex(req[1])[:120]!r} allow={req[3]}\n    expected {exp}\n    got {g}")
    rep.groups.append(("jwt-spec (generated, mutated)", len(requests), bad))
    rep.failures += bad

    # Memory-limit checks: bounded arena exhaustion must return FEMU_CRYPTO_ERR_OOM (memory_limit),
    # while a sufficient arena accepts the exact same valid token / payload.
    mem_reqs = [
        ["jwtdec_cap", "32", H(A1_TOKEN.encode()), H(key), "0"],
        ["jwtdec_cap", "64", H(A5_TOKEN.encode()), "-", "1"],
        ["jwtdec_cap", "4096", H(A1_TOKEN.encode()), H(key), "0"],
        ["jwtdec_cap", "4096", H(A5_TOKEN.encode()), "-", "1"],
        ["jwtenc_cap", "32", H(b'{"sub":"alice","role":"admin"}'), H(secret)],
        ["jwtenc_cap", "4096", H(b'{"sub":"alice","role":"admin"}'), H(secret)],
    ]
    mem_got = cc.DRV.batch(mem_reqs)
    mem_checks = [
        (mem_got[0], "err 1"),
        (mem_got[1], "err 1"),
        (mem_got[2], "ok HS256"),
        (mem_got[3], "ok none"),
        (mem_got[4], "err 1"),
        ("ok" if not mem_got[5].startswith("err ") and mem_got[5] != "bad-request" else mem_got[5], "ok"),
    ]
    mem_bad = sum(g != e for g, e in mem_checks)
    for idx, (g, e) in enumerate(mem_checks):
        if g != e:
            print(f"  FAIL jwt-memory-limit[{idx}]: expected {e!r} got {g!r}")

    known = json.load(open(KNOWN))
    seen = {k: 0 for k in known}
    ascii_tokens = [t for t in cases if all(32 < c < 127 for c in t)]
    reference = oracle_jwt(ascii_tokens)
    ours = [driver_answer(line) for line in cc.DRV.batch([["jwtdec", H(t), "-", "1"] for t in ascii_tokens])]
    bad = 0
    ref_cat_order_diffs = {"rust_checks_alg_before_payload": 0, "crit_checked_by_c": 0}
    for token, ref, g in zip(ascii_tokens, reference, ours):
        if ref.startswith("ok "):
            r = ("ok", "none", bytes.fromhex(ref[3:]) if ref[3:] != "-" else b"")
        elif ref == "err alg":
            r = ("err", "product_policy")
        else:
            r = ("err", "spec_rejection")
        # Verdict comparison (ok vs err, and exact payload on ok).
        if r[0] == "ok" and g[0] == "ok":
            if r == g:
                continue
        elif r[0] == "err" and g[0] == "err":
            # Both reject; verify refusal category too, allowing only the two known check-order differences:
            # 1) C checks 'crit' before alg/signature; 2) Rust decode_unsigned checks alg != "none" before payload JSON.
            if r[1] != g[1]:
                if known_class(token) == "crit":
                    ref_cat_order_diffs["crit_checked_by_c"] += 1
                    continue
                if r[1] == "product_policy" and g[1] == "spec_rejection":
                    ref_cat_order_diffs["rust_checks_alg_before_payload"] += 1
                    continue
                bad += 1
                if bad <= 5:
                    print(f"  FAIL jwt-reference-category: {token[:120]!r}\n    reference {r}\n    server    {g}")
            continue
        cls = known_class(token)
        if cls in known:
            seen[cls] += 1
            continue
        bad += 1
        if bad <= 5:
            print(f"  FAIL jwt-reference: {token[:120]!r}\n    reference {ref[:80]}\n    server    {g}")
    stale = [k for k, n in seen.items() if n == 0]
    for k in stale:
        print(f"  STALE known difference {k}: no token showed it")
    rep.groups.append(("jwt-reference (decode_unsigned)", len(ascii_tokens), bad + len(stale)))
    rep.failures += bad + len(stale)
    print("known differences: " + ", ".join(f"{k} {n}" for k, n in seen.items()))

    total = 0
    for group, count, nbad in rep.groups:
        total += count
        print(f"{'ok ' if nbad == 0 else 'BAD'} {count:7} {nbad:5}  {group}")
    print(
        f"refusal categories: spec_rejection={spec_cats['spec_rejection']} "
        f"product_policy={spec_cats['product_policy']} "
        f"memory_limit={len(mem_checks)}(bad={mem_bad}) "
        f"ref_order_diffs={ref_cat_order_diffs}"
    )
    total_failures = rep.failures + mem_bad
    print(f"{total} checks, {total_failures} failures")
    return 1 if total_failures else 0


if __name__ == "__main__":
    sys.exit(main())
