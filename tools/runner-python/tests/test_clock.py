"""Unit tests for the Python Functions runner virtual clock."""

import datetime
import json
import time
import unittest

from fireemu_runner.clock import RuntimeClock, from_environment


class RuntimeClockTests(unittest.TestCase):
    def test_virtual_clock_patches_time_and_datetime_and_updates_on_clock_set(self):
        # 2026-06-01T00:00:00Z = 1780272000s
        base_sec = 1780272000
        clock = from_environment(
            {
                "FIREEMU_CLOCK_JSON": json.dumps(
                    {
                        "date": "virtual",
                        "instantNanos": str(base_sec * 1_000_000_000),
                        "elapsedNanos": "0",
                        "following": False,
                        "revision": "1",
                    }
                )
            }
        )
        clock.install()
        try:
            self.assertEqual(time.time_ns(), base_sec * 1_000_000_000)
            self.assertAlmostEqual(time.time(), float(base_sec), places=6)
            now = datetime.datetime.now(datetime.timezone.utc)
            self.assertIsInstance(now, datetime.datetime)
            self.assertIsInstance(datetime.datetime.utcnow(), datetime.datetime)
            self.assertIsInstance(datetime.date.today(), datetime.date)
            self.assertEqual((now.year, now.month, now.day), (2026, 6, 1))

            # Advance by 1 day via clock:set frame
            next_sec = base_sec + 86400
            status = clock.update(
                {
                    "type": "clock:set",
                    "revision": "2",
                    "instantNanos": str(next_sec * 1_000_000_000),
                    "elapsedNanos": str(86400 * 1_000_000_000),
                    "following": False,
                }
            )
            self.assertEqual(status["instantNanos"], str(next_sec * 1_000_000_000))
            now2 = datetime.datetime.now(datetime.timezone.utc)
            self.assertEqual((now2.year, now2.month, now2.day), (2026, 6, 2))

            # Stale revision is rejected
            with self.assertRaises(ValueError):
                clock.update(
                    {
                        "type": "clock:set",
                        "revision": "1",
                        "instantNanos": str(base_sec * 1_000_000_000),
                        "elapsedNanos": "0",
                        "following": False,
                    }
                )
        finally:
            clock.uninstall()

    def test_datetime_keeps_the_last_microsecond_of_its_supported_range(self):
        clock = RuntimeClock({"date": "virtual", "instantNanos": "253402300799999999000"})
        clock.install()
        try:
            value = datetime.datetime.now(datetime.timezone.utc)
            self.assertEqual(value.isoformat(), "9999-12-31T23:59:59.999999+00:00")
        finally:
            clock.uninstall()

    def test_real_policy_does_not_patch_clock(self):
        clock = RuntimeClock({"date": "real"})
        clock.install()
        self.assertFalse(clock._installed)


if __name__ == "__main__":
    unittest.main()


class ClockBoundaryTest(unittest.TestCase):
    def test_a_negative_elapsed_time_is_refused_at_minus_one_and_zero_is_accepted(self):
        with self.assertRaisesRegex(ValueError, "negative timer elapsed time"):
            RuntimeClock({"elapsedNanos": "-1"})
        clock = RuntimeClock({"elapsedNanos": "0"})
        with self.assertRaisesRegex(ValueError, "negative timer elapsed time"):
            clock.update({"revision": "1", "instantNanos": "5", "elapsedNanos": "-1"})
        clock.update({"revision": "1", "instantNanos": "5", "elapsedNanos": "0"})
        self.assertEqual(clock.current_instant_nanos(), 5)

    def test_an_update_with_the_current_revision_is_applied_and_an_older_one_is_stale(self):
        clock = RuntimeClock({"revision": "2", "instantNanos": "1"})
        clock.update({"revision": "2", "instantNanos": "7", "elapsedNanos": "3"})
        self.assertEqual(clock.current_instant_nanos(), 7)
        with self.assertRaisesRegex(ValueError, "stale clock revision"):
            clock.update({"revision": "1", "instantNanos": "9", "elapsedNanos": "3"})
        self.assertEqual(clock.current_instant_nanos(), 7)
