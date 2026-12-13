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


def projected_cases(run, profile, argument, badsort, table):
    import csv

    result = {}
    with table.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row["Profile"] != profile:
                continue
            mapping, key = {
                "collision": ({"v": "src", "dst.k": "v"}, "v.k"),
                "child": ({"dst": "src"}, "dst.k"),
                "quoted": ({"dst": "src"}, "`dst`.`k`"),
                "parent": ({"dst.k": "v"}, "dst"),
                "siblings": ({"dst.k": "group", "dst.x": "v"}, "dst"),
                "exact": ({"dst": "v"}, "dst"),
                "missing": ({"dst.k": "absent"}, "dst"),
            }[row["Path"]]
            mapping["tie"] = "v"
            fields = {alias: {"fieldReferenceValue": source} for alias, source in mapping.items()}
            project = {"name": "select", "args": [{"mapValue": {"fields": fields}}]}
            direction = row["Direction"]
            reverse = "ascending" if direction == "descending" else "descending"
            args = [argument(key, direction)]
            if row["Keys"] in ("two", "badThird"):
                args.append(argument("tie", reverse))
            stages = [project]
            if row["Keys"].startswith("bad"):
                args.extend(badsort["args"])
                stages = []
            status, body = run(stages + [{"name": "sort", "args": args}])
            assert (status != 200) == row["Keys"].startswith("bad"), (row, status, body)
            result["projected_" + "_".join(row.values())] = status, body
    valid = argument("v", "ascending")
    invalid = badsort["args"][0]
    bad_limit = {"name": "limit", "args": [{"stringValue": "x"}]}
    for index, args in enumerate(([invalid, valid], [valid, invalid])):
        result[f"projected_bad_sort_{index}"] = run([{"name": "sort", "args": args}, bad_limit])
    return result
