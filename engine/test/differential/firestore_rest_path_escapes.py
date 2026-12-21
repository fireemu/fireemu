"""Compare percent-decoding of REST document paths with the reference (RFC 3986 section 2.1).

Each segment of a document path is percent-decoded once. Escapes that decode to valid UTF-8 (other than `/`) must
name the document whose ID is the decoded text, as RFC 3986 reads it (`urllib.parse.unquote`): a PATCH answers with
that name. Malformed escapes, an encoded `/` and escapes that do not decode to UTF-8 are refused. Seeded segments
mixing these escapes are sent to both servers, in both profiles, and the status and body of every answer must match.
"""
import argparse
from pathlib import Path
import random
from urllib.parse import unquote_to_bytes

from firestore_create_collection_id import DOCS, RESOURCE, request, server

ESCAPES = ["%41", "%61", "%7E", "%7e", "%20", "%2B", "+", "%25", "%3A", "%3a", "%C3%A9", "%c3%a9", "%E3%81%82",
           "%F0%9F%98%80", "%2F", "%2f", "%00", "%01", "%7F", "%FF", "%C3", "%C0%AF", "%ED%A0%80", "%F4%90%80%80",
           "%", "%2", "%G1", "%1G", "%%", "%+1", "a", "b", "_", "-", ".", "~", "(", ")", "!", "$", "'", "*", ",", ";", "="]
FIXED = ["%41bc", "a%20b", "%C3%A9t%C3%A9", "x%2Fy", "x%2fy", "x%00", "x%FF", "x%", "x%2", "x%zz", "%E2%82%AC",
         "a+b", "%25%32%46", "%2525", "%3Fq", "%23f", "%5B%5D"]


def segments(rng, count):
    out = list(FIXED)
    for _ in range(count):
        out.append("".join(rng.choice(ESCAPES) for _ in range(rng.randint(1, 5))))
    return out


def expected_id(seg):
    """The document ID RFC 3986 decoding gives, or None when the server must refuse the segment."""
    if "%" in seg:
        i = 0
        while i < len(seg):
            if seg[i] == "%":
                h = seg[i + 1:i + 3]
                if len(h) != 2 or any(c not in "0123456789abcdefABCDEF" for c in h):
                    return None
                i += 3
            else:
                i += 1
    try:
        raw = unquote_to_bytes(seg).decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    return None if "/" in raw else raw


def observe(binary, profile, reference, segs):
    out = {}
    with server(binary, profile, reference) as host:
        for seg in segs:
            path = f"{DOCS}/c/{seg}"
            out["PATCH", seg] = request(host, "PATCH", path, {"fields": {}})
            out["GET", seg] = request(host, "GET", path)
            out["DELETE", seg] = request(host, "DELETE", path)
            out["LIST", seg] = request(host, "GET", f"{path}/sub")
            out["CREATE", seg] = request(host, "POST", f"{DOCS}/{seg}?documentId=d", {"fields": {}})
            out["QUERY", seg] = request(host, "POST", f"{path}:runQuery", {"structuredQuery": {"from": [{"collectionId": "s"}]}})
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--count", type=int, default=150)
    args = parser.parse_args()
    segs = segments(random.Random(3986), args.count)
    failed = 0
    for profile in ("emulator", "strict"):
        expected = observe(args.reference.resolve(), profile, True, segs)
        actual = observe(args.native.resolve(), profile, False, segs)
        diff = [key for key in expected if actual[key] != expected[key]]
        spec = []
        for seg in segs:
            want = expected_id(seg)
            status, body = actual["PATCH", seg]
            if want is None or any(ord(c) < 0x20 or ord(c) == 0x7F for c in want):
                # refused by RFC 3986 decoding, or an ID with a control character, which Firestore refuses
                if status != 400:
                    spec.append((seg, "must be refused", status, body))
            elif want in ("", ".", "..") or want.startswith("__") and want.endswith("__"):
                pass  # names Firestore refuses for their own reasons
            elif status != 200 or body.get("name") != f"{RESOURCE}/c/{want}":
                spec.append((seg, want, status, body))
        print(f"{profile}: {len(segs)} segments, {len(expected)} answers compared with the reference, "
              f"{len(diff)} differences, {len(spec)} RFC 3986 failures")
        kinds = {}
        for key in diff:
            kinds.setdefault((expected[key][0], actual[key][0], str(expected[key][1])[:60], str(actual[key][1])[:60]), []).append(key)
        for k, v in kinds.items():
            print("  kind", len(v), k, v[:3])
        for key in diff[:0]:
            print("  reference", key, repr(expected[key])[:160], "/ server", repr(actual[key])[:160])
        for item in spec[:10]:
            print("  RFC 3986", repr(item)[:300])
        failed += len(diff) + len(spec)
    assert not failed, failed


if __name__ == "__main__":
    main()
