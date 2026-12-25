"""Compare scheduler resources with and without an ordinary subscriber."""
import csv
from pathlib import Path
import random
import sys

from functions_provision import PROJECT, run_manifest

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-scheduled-topic.tsv"


def main(native, rust):
    rng = random.Random(1234)
    with TABLE.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for row in rows:
        strict = row["Profile"] == "strict"
        generation = int(row["Generation"])
        name = f"dailyJob{rng.randrange(100000)}"
        scheduled = {"name": name, "region": row["Region"], "generation": generation,
                     "trigger": {"type": "schedule", "schedule": "every 5 minutes", "timeZone": "UTC"}}
        topic = f"firebase-schedule-{name}" + ("-" + row["Region"] if strict else "")
        topics = {topic} if not strict or generation == 1 else set()
        subscribed = set() if strict else {topic}
        functions = [scheduled]
        if row["Shape"] != "alone":
            shared = "other-topic" if row["Shape"] == "separate" else topic
            topics.add(shared)
            subscribed.add(shared)
            functions.insert(0 if row["Shape"] == "last" else 1, {
                "name": "receive", "generation": 1, "region": "us-central1",
                "trigger": {"type": "pubsub", "topic": shared}})
        expected = run_manifest(rust, True, row, functions)
        if expected is not None:
            prefix = f"projects/{PROJECT}/"
            assert [item["name"] for item in expected["topics"].get("topics", [])] == [
                prefix + "topics/" + key for key in sorted(topics)], (row, expected)
            subs = expected["subscriptions"].get("subscriptions", [])
            assert [(item["topic"], item["name"]) for item in subs] == [
                (prefix + "topics/" + key, prefix + "subscriptions/emulator-sub-" + key)
                for key in sorted(subscribed)], (row, expected)
        actual = run_manifest(native, False, row, functions)
        assert actual == expected, (row, expected, actual)
    print(f"{len(rows)} scheduled Functions Pub/Sub startup cases match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
