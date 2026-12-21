"""Index-file TTL rejection cases shared by startup and live reload."""
import csv
import json
from pathlib import Path


def check(ok, detail):
    """Like assert, but kept under python3 -O."""
    if not ok:
        raise AssertionError(detail)


def cases(phase):
    seen = set()
    with (Path(__file__).resolve().parents[2] / "verification/pict/ttl-errors.tsv").open() as table:
        for fault, when, prefix in list(csv.reader(table, delimiter="\t"))[1:]:
            if when == phase:
                seen.add(fault)
                yield fault, document(fault, prefix == "valid")
    check(KNOWN.keys() <= seen, "Obsolete TTL diagnostic pin")


def document(fault, prefix):
    def policy(group, field):
        return {"collectionGroup": group, "fieldPath": field, "ttl": True}

    groups = {"emptyId": "", "longId": "g" * 1501, "slash": "a/b", "indexedGroup": "a/b", "dot": ".", "dots": "..",
              "reservedId": "__id__", "controlId": "a\tbc"}
    fields = {"name": "__name__", "wildcard": "*", "empty": "", "segment": "a..b", "indexedPath": "a..b", "quote": "a.`x",
              "special": "a.b-c", "control": "a.`é\tx`", "reserved": "a.__x__", "longSegment": "x" * 1501,
              "longPath": "x." + "y" * 1499, "precedence": "*", "indexed": "__name__"}
    rows = [policy("first", "expire")] if prefix else []
    if prefix and fault == "name":
        rows.extend([policy("first", "`expire`"), policy("boundary", "z" * 1500)])
    if fault == "limit":
        rows.extend(policy(f"group{i}", "end") for i in range(64 - len(rows)))
    if fault == "conflict":
        rows.append(policy("items", "`expires`"))
    row = policy(groups.get(fault, "items"), fields.get(fault, "end"))
    if fault == "missingGroup":
        del row["collectionGroup"]
    if fault == "missingField":
        del row["fieldPath"]
    if fault == "type":
        row["ttl"] = "true"
    if fault in ("indexed", "indexedGroup", "indexedPath"):
        row["indexes"] = []
    if fault.startswith("strict"):
        for prior in rows:
            prior["indexes"] = []
        row = policy("c" * 201, "f" * 201)
        if fault == "strictMode":
            row["indexes"] = [{}]
        if fault == "strictNull":
            row["indexes"] = [None]
    if fault == "emulatorNull":
        row["indexes"] = [None]
    if fault == "oversized":
        row = policy("items", "x" * 20000)
    indexes = []
    if fault == "overrideScope":
        row["indexes"] = [{"order": "ASCENDING", "queryScope": "s" * 201}]
    if fault == "compositeScope":
        indexes.append({"collectionGroup": "items", "fields": [], "queryScope": "s" * 201})
    rows.append(row)
    if fault == "precedence":
        rows.append(dict(policy("later", "bad"), ttl=1))
    return json.dumps({"indexes": indexes, "fieldOverrides": rows})


KNOWN = json.loads(Path(__file__).with_name("ttl_known.json").read_text())


def compare(fault, native, reference, phase):
    """Return whether the case is one of the pinned known differences."""
    pin = KNOWN.get(fault)
    if pin is None:
        check(native == reference, (fault, native, reference))
        return False
    check(pin["escape"] and pin["reason"], fault)
    prefix = b"error: " if phase == "startup" else b"warning: Firestore index reload failed; keeping the last-known-good indexes: "
    text = pin["reference"].encode()
    check(native != reference, fault)
    check(reference == prefix + text + b"\n", (fault, reference))
    check(native == prefix + text.replace(b"\t", b"\\x09") + b"\n", (fault, native))
    return True
