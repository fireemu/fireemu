"""Shared inputs for Enterprise remove_fields wire comparisons."""
import csv
import pathlib


def cases():
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-remove.tsv"
    for path in (table, table.with_name("enterprise-pipeline-remove-chain.tsv"), table.with_name("enterprise-pipeline-length.tsv")):
        with path.open() as handle:
            yield from csv.DictReader(handle, delimiter="\t")


def sources(transport):
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-source.tsv"
    with table.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row["Transport"] == transport:
                yield row


def paths(row):
    key = row["Paths"]
    return {"quoted": ["`__name__`"], "multiple": ["__name__", "v.x", "missing"],
            "duplicate": ["v", "v"]}.get(key, [key])


def document(n):
    value = {"integerValue": str(n)}
    if n == 2:
        value = {"mapValue": {"fields": {"x": value}}}
    return {"fields": {"v": value}}


def plan(row, remove, offset, empty):
    return {"full": [remove], "before": [offset, remove], "after": [remove, offset],
            "empty": [remove, empty]}[row["Plan"]]


def chain(row, remove, offset, limit, sort):
    middle = {"adjacent": [], "offset": [offset(1)], "limit": [limit], "empty": [offset(2)],
              "third": [remove("v.x")], "sortName": [sort("__name__", "ascending")],
              "sortV": [sort("v", "descending")]}
    padding = [remove("v.missing")] * (int(row.get("Depth", 4)) - 4)
    return [remove(row["First"]), *padding, *middle[row["Between"]], remove(row["Second"])]
