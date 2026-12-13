"""Shared sort specifications for REST and gRPC pipeline comparisons."""


def document(n):
    return {"fields": {"v": {"integerValue": str(n)}, "group": {"integerValue": str(n % 2)}}}


def keys(row):
    primary = row["Direction"]
    reverse = "ascending" if primary == "descending" else "descending"
    return {
        "plain": [("__name__", primary)],
        "quoted": [("`__name__`", primary)],
        "ordinary": [("v", primary)],
        "mixed": [("group", primary), ("v", reverse)],
        "tie": [("group", primary), ("absent", reverse)],
        "missing": [("absent", primary), ("v", primary)],
        "name": [("group", primary), ("__name__", reverse)],
        "project": [("__name__", primary), ("v", reverse)],
        "three": [("absent", reverse), ("group", primary), ("v", reverse)],
    }[row["Field"]]
