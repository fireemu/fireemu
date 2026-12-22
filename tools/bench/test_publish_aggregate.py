import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from publish_aggregate import aggregate, main as publish_main
from report import render


def _make_runner_dir(
    base: Path,
    name: str,
    *,
    eligible: bool = True,
    synthetic: bool = False,
    tier: str = "standard",
    binary_sha: str = "a" * 64,
    startup_ratio: float = 20.0,
    startup_ci_low: float = 19.0,
    startup_ci_high: float = 21.0,
    pairs: int = 6,
) -> Path:
    d = base / name
    d.mkdir(parents=True, exist_ok=True)
    manifest = {
        "timestamp_utc": "2026-12-01T00:00:00Z",
        "fireemu_version": "0.74.0",
        "commit": "eebf2f86c",
        "binary_sha256": binary_sha,
        "firebase_tools_version": "15.37.0",
        "java_version": "21.0.8",
        "jars": {"cloud-firestore-emulator-v1.20.2.jar": "b" * 64},
        "profile": "emulator",
        "tier": tier,
        "supervisor": "systemd",
        "synthetic": synthetic,
    }
    summary = {
        "schema_version": 2,
        "synthetic": synthetic,
        "eligible": eligible,
        "expected_pairs": pairs,
        "failed_trials": 0,
        "dataset_mismatch": [],
        "withholding_reasons": [] if eligible else ["synthetic failure"],
        "rows": [
            {
                "metric": "startup/sdk-usable-ms",
                "unit": "ms",
                "display_unit": "ms",
                "direction": "lower-is-better",
                "status": "paired",
                "n_pairs": pairs,
                "official_median": 2263.96,
                "fireemu_median": 103.11,
                "benefit_ratio": startup_ratio,
                "ci95_low": startup_ci_low,
                "ci95_high": startup_ci_high,
            },
            {
                "metric": "idle-empty/pss_bytes",
                "unit": "bytes",
                "display_unit": "MiB",
                "direction": "lower-is-better",
                "status": "paired",
                "n_pairs": pairs,
                "official_median": 388.21 * 1024 * 1024,
                "fireemu_median": 15.40 * 1024 * 1024,
                "benefit_ratio": 25.22,
                "ci95_low": 25.0,
                "ci95_high": 25.5,
            },
            {
                "metric": "runtime/cgroup-memory-peak-through-prestop",
                "unit": "bytes",
                "display_unit": "MiB",
                "direction": "lower-is-better",
                "status": "paired",
                "n_pairs": pairs,
                "official_median": 826.86 * 1024 * 1024,
                "fireemu_median": 67.11 * 1024 * 1024,
                "benefit_ratio": 12.26,
                "ci95_low": 11.55,
                "ci95_high": 13.05,
            },
            {
                "metric": "get-c1/throughput_rps",
                "unit": "req/s",
                "display_unit": "req/s",
                "direction": "higher-is-better",
                "status": "paired",
                "n_pairs": pairs,
                "official_median": 400.0,
                "fireemu_median": 1200.0,
                "benefit_ratio": 3.0,
                "ci95_low": 2.8,
                "ci95_high": 3.2,
            },
        ],
    }
    (d / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (d / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (d / "run-status.json").write_text(json.dumps({"failures": 0, "asset_hashes_unchanged": True}), encoding="utf-8")
    return d


class PublishAggregateTests(unittest.TestCase):
    def test_aggregates_three_runners_and_preserves_range_and_intervals(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            r1 = _make_runner_dir(base, "r1", startup_ratio=19.5, startup_ci_low=18.5, startup_ci_high=20.5)
            r2 = _make_runner_dir(base, "r2", startup_ratio=21.0, startup_ci_low=20.0, startup_ci_high=22.0)
            r3 = _make_runner_dir(base, "r3", startup_ratio=22.5, startup_ci_low=21.5, startup_ci_high=23.5)

            doc = aggregate([r1, r2, r3], min_runners=3)
            self.assertEqual(doc["environment"]["runnerCount"], 3)
            self.assertEqual(doc["environment"]["pairsPerRunner"], 6)
            startup = doc["headline"]["startupMs"]
            self.assertEqual(startup["ratioMedian"], 21.0)
            self.assertEqual(startup["ratioRange"], [19.5, 22.5])
            self.assertEqual(len(startup["runnerIntervals"]), 3)
            self.assertTrue(startup["advantageClaimAllowed"])
            self.assertEqual(doc["headline"]["idleMemoryMiB"]["officialMedian"], 388.21)
            self.assertEqual(doc["headline"]["idleMemoryMiB"]["fireemuMedian"], 15.4)
            self.assertEqual(doc["headline"]["throughput"]["workloadCount"], 1)

    def test_optional_binary_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _make_runner_dir(Path(tmp), "r1")
            self.assertNotIn("binarySizeMiB", aggregate([runner])["headline"])
            path = runner / "manifest.json"
            manifest = json.loads(path.read_text())
            manifest["binaryBytes"] = 1572864
            path.write_text(json.dumps(manifest))
            doc = aggregate([runner])
            self.assertEqual(doc["headline"]["binarySizeMiB"], 1.5)
            self.assertEqual(doc["fireemu"]["binaryBytes"], 1572864)

    def test_ci_crossing_one_disables_advantage_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            r1 = _make_runner_dir(base, "r1", startup_ratio=1.1, startup_ci_low=0.95, startup_ci_high=1.25)
            doc = aggregate([r1])
            self.assertFalse(doc["headline"]["startupMs"]["advantageClaimAllowed"])

    def test_rejects_ineligible_synthetic_smoke_and_binary_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with self.assertRaises(ValueError):
                aggregate([_make_runner_dir(base, "ineligible", eligible=False)])
            with self.assertRaises(ValueError):
                aggregate([_make_runner_dir(base, "synth", synthetic=True)])
            with self.assertRaises(ValueError):
                aggregate([_make_runner_dir(base, "smoke", tier="smoke")])
            with self.assertRaises(ValueError):
                aggregate([_make_runner_dir(base, "only1")], min_runners=3)

            r1 = _make_runner_dir(base, "m1", binary_sha="a" * 64)
            r2 = _make_runner_dir(base, "m2", binary_sha="c" * 64)
            with self.assertRaises(ValueError):
                aggregate([r1, r2])

    def test_cli_returns_nonzero_on_rejection_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bad = _make_runner_dir(base, "bad", eligible=False)
            out = base / "latest.json"
            code = publish_main(["--input", str(bad), "--out", str(out)])
            self.assertNotEqual(code, 0)
            self.assertFalse(out.exists())

    def test_report_rejects_missing_dataset_digest_on_both_sides(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "manifest.json").write_text(json.dumps({
                "commit": "eebf2f86c",
                "tier": "standard", "profile": "emulator", "supervisor": "systemd",
                "config": {"pairs": 1}, "startup_only": False,
            }), encoding="utf-8")
            (root / "run-status.json").write_text(json.dumps({
                "failures": 0, "asset_hashes_unchanged": True,
            }), encoding="utf-8")
            for engine in ("official", "fireemu"):
                b = root / f"block-0-{engine}"
                b.mkdir()
                (b / "trial.json").write_text(json.dumps({
                    "block": 0, "discard": False, "engine": engine, "ok": True,
                    "profile": "emulator", "usable_ready_ms": 100.0,
                    "phases": [{"name": "seed-and-verify", "data": {}}],
                    "cases": [],
                }), encoding="utf-8")
                (b / "samples.jsonl").write_text("", encoding="utf-8")

            eligible = render(root)
            self.assertFalse(eligible)
            summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["dataset_mismatch"], [0])


if __name__ == "__main__":
    unittest.main()
