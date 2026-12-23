#!/usr/bin/env python3
"""Unit tests for tools/upstream-watch (parsers, state, budget fail-closed, sanitization, security)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import collect  # noqa: E402
import common  # noqa: E402
import open_issues  # noqa: E402
import triage  # noqa: E402


class TestParsers(unittest.TestCase):
    def test_gcp_atom_parser_and_empty_failure(self) -> None:
        xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <id>tag:cloud.google.com,2026:fs-1</id>
            <title>Firestore Enterprise 16 MiB documents</title>
            <updated>2026-12-20T00:00:00Z</updated>
            <link href="https://docs.cloud.google.com/firestore/docs/release-notes" />
            <content type="html">&lt;p&gt;Max document size increased to 16 MiB.&lt;/p&gt;</content>
          </entry>
        </feed>"""
        items = collect.parse_gcp_atom("gcp-firestore", xml)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["stable_id"], "tag:cloud.google.com,2026:fs-1")
        self.assertIn("16 MiB", items[0]["body"])

        empty_xml = b'<feed xmlns="http://www.w3.org/2005/Atom"></feed>'
        with self.assertRaises(ValueError):
            collect.parse_gcp_atom("gcp-firestore", empty_xml)

    def test_firebase_releases_html_excludes_cli_and_uses_content_hash_id(self) -> None:
        html_doc = """
        <html><body>
          <h2>December 20, 2026</h2>
          <h3 id="sec-1">Firebase CLI (v16.1.0)</h3>
          <p>Released CLI v16.1.0.</p>
          <h3 id="sec-2">Cloud Firestore</h3>
          <p>Enterprise edition now supports 16 MiB documents.</p>
          <h3 id="sec-3">Firebase Authentication</h3>
          <p>Added new TOTP validation error code.</p>
        </body></html>
        """
        items = collect.parse_firebase_releases_html(html_doc)
        self.assertEqual(len(items), 2)
        titles = [it["title"] for it in items]
        self.assertFalse(any("Firebase CLI" in t for t in titles))
        # Changing h3 id attributes must NOT change stable_id
        html_reordered_ids = html_doc.replace('id="sec-2"', 'id="sec-99"')
        items2 = collect.parse_firebase_releases_html(html_reordered_ids)
        self.assertEqual(items[0]["stable_id"], items2[0]["stable_id"])

    def test_firebase_tools_deterministic_breaking_detection(self) -> None:
        releases = [
            {
                "tag_name": "v16.0.1",
                "name": "v16.0.1",
                "html_url": "https://github.com/firebase/firebase-tools/releases/tag/v16.0.1",
                "published_at": "2026-12-20T00:00:00Z",
                "body": "[BREAKING] Requires Java 25 for Firestore emulator.",
            },
            {
                "tag_name": "v16.0.0",
                "name": "v16.0.0",
                "html_url": "https://github.com/firebase/firebase-tools/releases/tag/v16.0.0",
                "published_at": "2026-12-19T00:00:00Z",
                "body": "Minor bugfix in hosting logs.",
            },
        ]
        items = collect.parse_firebase_tools_releases(releases)
        self.assertTrue(items[0]["deterministic_must_issue"])
        self.assertFalse(items[1]["deterministic_must_issue"])

    def test_downloadable_emulators_ts_parser(self) -> None:
        ts = """
        const DownloadDetails = {
          firestore: { version: "1.23.0", downloadPath: "..." },
          database: { version: "4.11.2" },
          pubsub: { version: "0.8.36" },
        };
        """
        vers = collect.parse_downloadable_emulators_ts(ts)
        self.assertEqual(vers["firestore"], "1.23.0")
        self.assertEqual(vers["database"], "4.11.2")
        self.assertEqual(vers["pubsub"], "0.8.36")


class TestStateAndCarryover(unittest.TestCase):
    def test_state_roundtrip_and_prune_preserves_pending_failed(self) -> None:
        now = datetime(2026, 12, 23, tzinfo=timezone.utc)
        old = (now - timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent = (now - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        st = {
            "schemaVersion": 1,
            "items": {
                "a:old_irrelevant": {"state": "irrelevant", "updated_at": old, "content_hash": "h1"},
                "a:old_pending": {"state": "pending", "updated_at": old, "content_hash": "h2"},
                "a:old_failed": {"state": "failed", "updated_at": old, "content_hash": "h3"},
                "a:recent_issued": {"state": "issued", "updated_at": recent, "content_hash": "h4"},
            },
        }
        body = common.render_state_issue_body(st)
        parsed = common.parse_state_issue_body(body)
        pruned = common.prune_state(parsed, now=now)
        self.assertNotIn("a:old_irrelevant", pruned["items"])
        self.assertIn("a:old_pending", pruned["items"])
        self.assertIn("a:old_failed", pruned["items"])
        self.assertIn("a:recent_issued", pruned["items"])

    def test_filter_candidates_carries_over_pending_and_skips_irrelevant(self) -> None:
        now = datetime(2026, 12, 23, tzinfo=timezone.utc)
        state = {
            "schemaVersion": 1,
            "items": {
                "gcp-firestore:1": {"state": "irrelevant", "content_hash": "h1"},
                "gcp-firestore:2": {"state": "pending", "content_hash": "h2"},
                "gcp-firestore:3": {"state": "failed", "content_hash": "h3"},
            },
        }
        collected = [
            {"source": "gcp-firestore", "stable_id": "1", "content_hash": "h1", "published_at": "2026-10-01T00:00:00Z"},
            {"source": "gcp-firestore", "stable_id": "2", "content_hash": "h2", "published_at": "2026-10-01T00:00:00Z"},
            {"source": "gcp-firestore", "stable_id": "3", "content_hash": "h3", "published_at": "2026-10-01T00:00:00Z"},
            {"source": "gcp-firestore", "stable_id": "4", "content_hash": "h4", "published_at": "2026-12-22T00:00:00Z"},
        ]
        cands = collect.filter_candidates(collected, state, is_bootstrap=False, now=now)
        keys = [c["item_key"] for c in cands]
        self.assertEqual(keys, ["gcp-firestore:2", "gcp-firestore:3", "gcp-firestore:4"])


class TestBudgetAndErrorClassification(unittest.TestCase):
    def test_anthropic_400_and_openai_spend_limit_classified_exhausted(self) -> None:
        e1 = common.HttpFetchError("bad req", status=400, body='{"error":{"type":"invalid_request_error","message":"Your credit balance is too low"}}')
        self.assertEqual(triage.classify_provider_error("anthropic", e1), "exhausted")

        e2 = common.HttpFetchError("limit", status=429, body='{"error":{"code":"project_spend_limit_exceeded"}}')
        self.assertEqual(triage.classify_provider_error("openai", e2), "exhausted")

        e3 = common.HttpFetchError("rate", status=429, body='{"error":{"code":"rate_limit_exceeded"}}')
        self.assertEqual(triage.classify_provider_error("openai", e3), "transient")

    def test_triage_fail_closed_still_issues_deterministic_items(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "candidates.json"
            tpath = Path(td) / "triage.json"
            cpath.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "candidates": [
                            {
                                "item_key": "firebase-tools:v16.0.1",
                                "source": "firebase-tools",
                                "stable_id": "v16.0.1",
                                "title": "firebase-tools v16.0.1",
                                "url": "https://github.com/firebase/firebase-tools/releases/tag/v16.0.1",
                                "published_at": "2026-12-20T00:00:00Z",
                                "content_hash": "abc",
                                "body": "[BREAKING] Requires Java 25",
                                "deterministic_must_issue": True,
                                "deterministic_reason": "Matched [BREAKING]",
                            },
                            {
                                "item_key": "gcp-firestore:99",
                                "source": "gcp-firestore",
                                "stable_id": "99",
                                "title": "Some update",
                                "url": "https://docs.cloud.google.com/firestore",
                                "published_at": "2026-12-20T00:00:00Z",
                                "content_hash": "def",
                                "body": "Details",
                                "deterministic_must_issue": False,
                                "deterministic_reason": "",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            env = {k: v for k, v in os.environ.items() if not k.startswith("UPSTREAM_WATCH_")}
            proc = subprocess.run(
                [sys.executable, str(ROOT / "triage.py"), "--in-candidates", str(cpath), "--out-triage", str(tpath)],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Triaged 2", proc.stdout)
            out = json.loads(tpath.read_text(encoding="utf-8"))
            self.assertEqual(out["aiDisabledReason"], "budget_or_monthly_cap_unset_fail_closed")
            by_key = {r["item_key"]: r for r in out["results"]}
            self.assertTrue(by_key["firebase-tools:v16.0.1"]["should_issue"])
            self.assertFalse(by_key["gcp-firestore:99"]["should_issue"])
            self.assertEqual(by_key["gcp-firestore:99"]["decision"], "pending")


class TestSanitizationAndCrossCheck(unittest.TestCase):
    def test_sanitize_ai_text_defangs_all_vectors(self) -> None:
        raw = (
            "Check https://evil.example/phish and [click](https://evil.example) "
            "and ![img](https://evil.example/x.png) @admin #123 fireemu/fireemu#45 "
            "GH-99 <!-- inject --> <script>alert(1)</script>"
        )
        sanitized = common.sanitize_ai_text(raw)
        self.assertNotIn("https://evil.example", sanitized)
        self.assertNotIn("<!--", sanitized)
        self.assertNotIn("<script>", sanitized)
        self.assertNotIn("@admin", sanitized)
        self.assertIn("@\u200badmin", sanitized)
        self.assertNotIn("#123", sanitized)
        self.assertIn("#\u200b123", sanitized)
        self.assertNotIn("fireemu/fireemu#45", sanitized)
        self.assertIn("GH-\u200b99", sanitized)

    def test_open_issues_rejects_unknown_item_key_from_triage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "candidates.json"
            tpath = Path(td) / "triage.json"
            spath = Path(td) / "state.json"
            cpath.write_text(json.dumps({"candidates": []}), encoding="utf-8")
            tpath.write_text(
                json.dumps({"results": [{"item_key": "injected:key", "should_issue": True}]}),
                encoding="utf-8",
            )
            spath.write_text(json.dumps({"stateIssueNumber": None, "state": common.empty_state()}), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "open_issues.py"),
                    "--repo-root",
                    str(ROOT.parent.parent),
                    "--in-candidates",
                    str(cpath),
                    "--in-triage",
                    str(tpath),
                    "--in-state",
                    str(spath),
                ],
                env={**os.environ, "DRY_RUN": "true"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("unknown item_key", proc.stderr)


if __name__ == "__main__":
    unittest.main()
