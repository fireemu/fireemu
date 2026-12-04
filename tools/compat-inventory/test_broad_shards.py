"""compat-broad shards are sized by measured duration, and retired suites stay out."""

import json
from pathlib import Path

import pytest

from broad_shards import CHUNK_SHARE, DURATIONS, ROOT, SPLIT_SHARE, assign, discover, node_ids, plan

HERE = Path(__file__).resolve().parent
PICT_TABLE = HERE / "broad-shards.pict.tsv"
PICT_SEEDS = HERE / "broad-shards.seed.tsv"


def write(root: Path, path: str, text: str = "") -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


WORKFLOW = """jobs:
  compat-broad-tests:
    env:
      RETIRED_SUITES: |
        tools/compat-broad/old
        tools/compat-broad/lane/test_stale.py
"""


@pytest.fixture
def repo(tmp_path):
    for path in [
        "tools/compat-broad/lane/test_a.py",
        "tools/compat-broad/lane/test_b.py",
        "tools/compat-broad/lane/test_stale.py",
        "tools/compat-broad/old/test_x.py",
        "tools/compat-broad/test_top.py",
        "tools/compat-broad/lane/helper.py",
    ]:
        write(tmp_path, path)
    write(tmp_path, ".github/workflows/compatibility-inventory.yml", WORKFLOW)
    return tmp_path


def test_discovery_excludes_retired_suites_by_file_or_directory(repo):
    assert discover(repo) == [
        "tools/compat-broad/lane/test_a.py",
        "tools/compat-broad/lane/test_b.py",
        "tools/compat-broad/test_top.py",
    ]
    assert discover(repo, include_retired=True) == [
        "tools/compat-broad/lane/test_stale.py",
        "tools/compat-broad/old/test_x.py",
    ]


def test_assignment_balances_measured_durations_deterministically():
    durations = {"a": 100.0, "b": 60.0, "c": 50.0, "d": 40.0, "e": 10.0}
    shards = assign(list(durations), durations, shards=2, default=5.0)
    assert shards == [["a", "d"], ["b", "c", "e"]]
    assert assign(list(durations), durations, shards=2, default=5.0) == shards


def test_every_file_lands_in_exactly_one_shard(repo):
    durations = {"tools/compat-broad/lane/test_a.py": 30.0}
    result = plan(repo, durations, shards=2, budget=100.0, default=10.0)
    flat = [path for shard in result["shards"] for path in shard["arguments"]]
    assert sorted(flat) == discover(repo)
    assert len(flat) == len(set(flat))


def test_shard_arguments_preserve_lexical_file_and_numeric_chunk_order(tmp_path):
    # Even when a lexically later file is heavier (assigned first), arguments inside a shard
    # must run in lexical path order so intra-directory helper imports stay deterministic;
    # and >10 chunks of one file must stay in numeric chunk order (#chunk0002 before #chunk0010).
    early = "tools/compat-broad/lane/test_a_early.py"
    heavy_late = "tools/compat-broad/lane/test_z_late.py"
    chunked = "tools/compat-broad/lane/test_m_chunked.py"
    for path in (early, heavy_late, chunked):
        write(tmp_path, path)
    write(tmp_path, ".github/workflows/compatibility-inventory.yml", "jobs:\n  compat-broad-tests: {}\n")

    budget = 1000.0
    # chunked is 1500s -> > 400s split limit, math.ceil(1500 / 120) = 13 chunks (>= 11 so chunk 10 vs 2 matters).
    durations = {early: 10.0, heavy_late: 300.0, chunked: 1500.0}
    planned = plan(
        tmp_path,
        durations,
        shards=2,
        budget=budget,
        default=10.0,
        collect=lambda _root, p: ids(p, 13),
    )
    shard_with_both = next(
        s["arguments"]
        for s in planned["shards"]
        if early in s["arguments"] and heavy_late in s["arguments"]
    )
    assert shard_with_both.index(early) < shard_with_both.index(heavy_late)

    for shard in planned["shards"]:
        chunk_args = [arg for arg in shard["arguments"] if arg.startswith(f"{chunked}::")]
        assert chunk_args == sorted(chunk_args), f"chunks out of numeric order: {chunk_args}"


def ids(path, count):
    return [f"{path}::test_{index:02d}" for index in range(count)]


def test_split_limit_boundary_keeps_exact_limit_whole_and_splits_above(repo):
    long = "tools/compat-broad/lane/test_a.py"
    budget = 1000.0
    exact_limit = budget * SPLIT_SHARE
    collected = []

    def collect(root, path):
        collected.append(path)
        return ids(path, 6)

    whole = plan(
        repo,
        {long: exact_limit, "tools/compat-broad/lane/test_b.py": 1.0, "tools/compat-broad/test_top.py": 1.0},
        shards=2,
        budget=budget,
        default=1.0,
        collect=collect,
    )
    assert collected == []
    assert any(long in shard["arguments"] for shard in whole["shards"])

    above = plan(
        repo,
        {long: exact_limit + 0.1, "tools/compat-broad/lane/test_b.py": 1.0, "tools/compat-broad/test_top.py": 1.0},
        shards=2,
        budget=budget,
        default=1.0,
        collect=collect,
    )
    assert collected == [long]
    assert all(long not in shard["arguments"] for shard in above["shards"])


def test_a_file_longer_than_the_split_limit_runs_as_contiguous_test_chunks(repo):
    long = "tools/compat-broad/lane/test_a.py"
    collected = []

    def collect(root, path):
        collected.append(path)
        return ids(path, 11)

    budget = 1000.0
    file_seconds = 600.0
    assert SPLIT_SHARE == 0.4
    assert CHUNK_SHARE == 0.12
    durations = {
        long: file_seconds,
        "tools/compat-broad/lane/test_b.py": 0.0,
        "tools/compat-broad/test_top.py": 0.0,
    }
    result = plan(repo, durations, shards=2, budget=budget, default=10.0, collect=collect)
    assert collected == [long]
    tests = ids(long, 11)
    # 600 s is over the split limit (0.4 * 1000 s = 400 s), so it runs as chunks of about
    # 0.12 * 1000 s = 120 s: five chunks of whole, adjacent tests.
    expected = [tests[0:3], tests[3:5], tests[5:7], tests[7:9], tests[9:11]]
    flat = [argument for shard in result["shards"] for argument in shard["arguments"]]
    assert long not in flat
    assert len(flat) == len(set(flat))
    assert sorted(argument for argument in flat if argument.startswith(long)) == tests
    for chunk in expected:
        assert any(
            shard["arguments"][i : i + len(chunk)] == chunk
            for shard in result["shards"]
            for i in range(len(shard["arguments"]))
        )
    # Each chunk weighs its share of the file's tests: 3/11 and 2/11 of 600 s.
    assert [shard["seconds"] for shard in result["shards"]] == [272.7, 327.3]


def test_a_single_test_over_the_budget_is_refused(repo):
    long = "tools/compat-broad/lane/test_a.py"
    with pytest.raises(ValueError, match="over the 100 s budget"):
        plan(
            repo,
            {long: 500.0},
            shards=3,
            budget=100.0,
            default=10.0,
            collect=lambda root, path: ids(path, 1),
        )


def test_too_few_shards_are_refused(repo):
    durations = {
        "tools/compat-broad/lane/test_a.py": 40.0,
        "tools/compat-broad/lane/test_b.py": 40.0,
        "tools/compat-broad/test_top.py": 40.0,
    }
    with pytest.raises(ValueError, match="over the 100 s budget"):
        plan(repo, durations, shards=1, budget=100.0, default=10.0)


def test_collected_ids_are_rebased_on_the_repository_path():
    # pytest prints IDs relative to its rootdir, which is not the repository root.
    listing = "\n".join(
        [
            "lane/test_a.py::test_one",
            "lane/test_a.py::test_two[x::y]",
            "",
            "2 tests collected in 0.01s",
        ]
    )
    assert node_ids("tools/compat-broad/lane/test_a.py", listing) == [
        "tools/compat-broad/lane/test_a.py::test_one",
        "tools/compat-broad/lane/test_a.py::test_two[x::y]",
    ]


def test_pict_table_covers_shard_planning_combinations(tmp_path):
    table_lines = PICT_TABLE.read_text(encoding="utf-8").splitlines()
    seed_lines = PICT_SEEDS.read_text(encoding="utf-8").splitlines()
    header = table_lines[0].split("\t")
    assert header == ["LongFile", "Unmeasured", "Retired", "Capacity"]
    data_lines = table_lines[1:]
    for seed in seed_lines[1:]:
        assert seed in data_lines

    for index, raw_row in enumerate(data_lines):
        row = dict(zip(header, raw_row.split("\t")))
        fixture = tmp_path / f"case_{index}"
        long_file = "tools/compat-broad/lane/test_long.py"
        base_file = "tools/compat-broad/lane/test_base.py"
        write(fixture, long_file)
        write(fixture, base_file)
        extra_files = []
        if row["Unmeasured"] == "many_light":
            for n in range(6):
                extra = f"tools/compat-broad/lane/test_light_{n}.py"
                write(fixture, extra)
                extra_files.append(extra)
        if row["Retired"] == "file_and_dir":
            write(fixture, "tools/compat-broad/old/test_x.py")
            write(fixture, "tools/compat-broad/lane/test_stale.py")
            write(fixture, ".github/workflows/compatibility-inventory.yml", WORKFLOW)
        else:
            write(fixture, ".github/workflows/compatibility-inventory.yml", "jobs:\n  compat-broad-tests: {}\n")

        budget = 200.0
        durations = {base_file: 30.0}
        if row["LongFile"] == "under_split":
            durations[long_file] = 60.0
            test_count = 4
        elif row["LongFile"] == "over_split_even":
            durations[long_file] = 120.0
            test_count = 10
        elif row["LongFile"] == "over_split_prime":
            durations[long_file] = 150.0
            test_count = 11
        else:
            durations[long_file] = 260.0
            test_count = 1

        shards = 3 if row["Capacity"] == "enough" else 1
        total_weight = durations[long_file] + durations[base_file] + len(extra_files) * 20.0
        should_fail = row["LongFile"] == "single_test_over_budget" or total_weight > shards * budget
        # Ensure too_few actually triggers failure when Capacity == too_few:
        if row["Capacity"] == "too_few":
            durations[base_file] = 160.0
            should_fail = True

        if should_fail:
            with pytest.raises(ValueError, match="over the 200 s budget"):
                plan(
                    fixture,
                    durations,
                    shards=shards,
                    budget=budget,
                    default=20.0,
                    collect=lambda _r, p, tc=test_count: ids(p, tc),
                )
        else:
            planned = plan(
                fixture,
                durations,
                shards=shards,
                budget=budget,
                default=20.0,
                collect=lambda _r, p, tc=test_count: ids(p, tc),
            )
            flat = [arg for shard in planned["shards"] for arg in shard["arguments"]]
            assert len(flat) == len(set(flat)), row
            assert all("old/" not in arg and "test_stale.py" not in arg for arg in flat), row
            assert all(shard["seconds"] <= budget for shard in planned["shards"]), row
            if row["LongFile"] == "under_split":
                assert long_file in flat, row
            else:
                assert long_file not in flat, row
                assert sorted(a for a in flat if a.startswith(long_file)) == ids(long_file, test_count), row


def test_repository_seven_shard_plan_is_measured_and_balanced():
    durations = json.loads(DURATIONS.read_text(encoding="utf-8"))["seconds"]
    active = discover(ROOT)
    unmeasured = [path for path in active if path not in durations]
    assert unmeasured == [], f"unmeasured compat-broad test files skew shard planning: {unmeasured[:10]}"

    planned = plan(ROOT, durations, shards=7, budget=35 * 60, default=60.0)
    shard_seconds = [shard["seconds"] for shard in planned["shards"]]
    assert max(shard_seconds) <= 1250.0, f"expected balanced shards <= 1250s, got {shard_seconds}"

    flat = [arg for shard in planned["shards"] for arg in shard["arguments"]]
    for heavy in [
        "tools/compat-broad/fs-request-bytes-boundary/test_request_bytes_recovery_executor.py",
        "tools/compat-broad/production-admission/test_recovery_extensions.py",
    ]:
        assert heavy not in flat, f"{heavy} must be chunked across shards rather than placed whole"
        assert any(arg.startswith(f"{heavy}::") for arg in flat)
