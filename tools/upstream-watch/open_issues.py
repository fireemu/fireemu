#!/usr/bin/env python3
"""Open English GitHub Issues for approved upstream-watch items and update the bot-authored state issue.

Security invariants:
  - Cross-checks triage.json against collect.py's candidates.json; rejects unknown item keys.
  - Title, URL, source, published date, and dedup marker come strictly from candidates.json.
  - AI text is strictly sanitized (no URLs, no @mentions, no #123 refs, no HTML/images).
  - Suggested repo file paths are validated against `git ls-files`.
  - DRY_RUN=true performs zero GitHub write API calls.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from common import (
    ISSUE_LABEL,
    STATE_ISSUE_LABEL,
    STATE_ISSUE_TITLE,
    HttpFetchError,
    env_bool,
    filter_valid_repo_paths,
    http_request,
    make_item_marker,
    prune_state,
    render_state_issue_body,
    repo_tracked_files,
    sanitize_ai_text,
    utc_now_iso,
)

GITHUB_API_HOSTS = frozenset({"api.github.com"})


def gh_api(repo: str, token: str, path: str, *, method: str = "GET", payload: dict[str, Any] | None = None) -> Any:
    url = f"https://api.github.com/repos/{repo}{path}"
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    _, _, raw, _ = http_request(
        url,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
        body=body,
        allowed_hosts=GITHUB_API_HOSTS,
        allow_redirects=False,
    )
    return json.loads(raw.decode("utf-8")) if raw else {}


def ensure_label(repo: str, token: str, name: str, color: str, description: str) -> None:
    try:
        gh_api(repo, token, f"/labels/{urllib.parse.quote(name, safe='')}")
    except HttpFetchError as exc:
        if exc.status == 404:
            gh_api(
                repo,
                token,
                "/labels",
                method="POST",
                payload={"name": name, "color": color, "description": description},
            )
        else:
            raise


def render_issue_title(cand: dict[str, Any]) -> str:
    """Build Issue title strictly from collect.py candidate metadata (never AI text)."""
    source = str(cand.get("source") or "upstream")
    raw_title = sanitize_ai_text(str(cand.get("title") or cand.get("stable_id") or "Upstream update"), max_len=140)
    prefix = f"[upstream-watch][{source}] "
    return (prefix + raw_title)[:200]


def render_issue_body(cand: dict[str, Any], triage_entry: dict[str, Any], tracked_files: set[str]) -> str:
    """Render an English GitHub Issue body with untrusted-data warning and sanitized AI context."""
    item_key = str(cand["item_key"])
    marker = make_item_marker(item_key)
    source = str(cand.get("source") or "")
    published = str(cand.get("published_at") or "unknown")
    url = str(cand.get("url") or "")
    det_reason = str(cand.get("deterministic_reason") or "")
    triage = triage_entry.get("triage") if isinstance(triage_entry.get("triage"), dict) else None

    lines = [
        "> **Automated upstream watch alert** — External release note content and AI triage summaries below "
        "are derived from untrusted upstream sources. Verify against the linked official source before making code changes.",
        "",
        f"- **Source**: `{source}`",
        f"- **Published**: `{published}`",
    ]
    if url.startswith("https://"):
        lines.append(f"- **Upstream URL**: {url}")
    if cand.get("deterministic_must_issue"):
        lines.append(f"- **Trigger**: Deterministic rule (`{sanitize_ai_text(det_reason, max_len=200)}`)")

    if triage:
        severity = sanitize_ai_text(str(triage.get("severity") or "unknown"), max_len=32)
        service = sanitize_ai_text(str(triage.get("service") or "unknown"), max_len=64)
        hint = sanitize_ai_text(str(triage.get("already_handled_hint") or "unknown"), max_len=32)
        summary = sanitize_ai_text(str(triage.get("summary_en") or ""), max_len=500)
        impact = sanitize_ai_text(str(triage.get("impact_en") or ""), max_len=800)
        valid_files = filter_valid_repo_paths(triage.get("suggested_files"), tracked_files)

        lines.extend(
            [
                f"- **Estimated Severity**: `{severity}`",
                f"- **Affected Service**: `{service}`",
                f"- **Already Handled Hint (advisory only)**: `{hint}`",
                "",
                "### Summary",
                summary or "_No summary provided._",
                "",
                "### Potential Fireemu Impact",
                impact or "_No impact analysis provided._",
            ]
        )
        if valid_files:
            lines.append("")
            lines.append("### Candidate Repository Files to Inspect")
            for fpath in valid_files:
                lines.append(f"- `{fpath}`")
    else:
        lines.extend(
            [
                "",
                "### Details",
                "```text",
                sanitize_ai_text(str(cand.get("body") or ""), max_len=1200),
                "```",
            ]
        )

    lines.extend(["", marker])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Open issues and update upstream-watch state issue.")
    parser.add_argument("--repo-root", default=".", help="Path to git repository root")
    parser.add_argument("--in-candidates", required=True, help="Input candidates.json from collect")
    parser.add_argument("--in-triage", required=True, help="Input triage.json from triage")
    parser.add_argument("--in-state", required=True, help="Input state-snapshot.json from collect")
    args = parser.parse_args()

    dry_run = env_bool("DRY_RUN", default=True)
    repo = os.environ.get("GITHUB_REPOSITORY", "fireemu/fireemu").strip()
    github_token = os.environ.get("GITHUB_TOKEN", "").strip()

    cand_doc = json.loads(Path(args.in_candidates).read_text(encoding="utf-8"))
    triage_doc = json.loads(Path(args.in_triage).read_text(encoding="utf-8"))
    state_doc = json.loads(Path(args.in_state).read_text(encoding="utf-8"))

    candidates_by_key: dict[str, dict[str, Any]] = {
        str(c["item_key"]): c for c in (cand_doc.get("candidates") or []) if isinstance(c, dict) and "item_key" in c
    }
    state_issue_number: int | None = state_doc.get("stateIssueNumber")
    state: dict[str, Any] = dict(state_doc.get("state") or {"schemaVersion": 1, "items": {}})
    state_items: dict[str, Any] = dict(state.get("items") or {})

    tracked_files = repo_tracked_files(args.repo_root)
    results = triage_doc.get("results") or []

    # Cross-check: every result must correspond to an authentic collect.py candidate.
    for entry in results:
        key = str(entry.get("item_key") or "")
        if key not in candidates_by_key:
            print(f"Security error: triage.json contains unknown item_key {key!r}", file=sys.stderr)
            return 1

    if not dry_run:
        if not github_token:
            print("GITHUB_TOKEN is required when DRY_RUN=false", file=sys.stderr)
            return 1
        ensure_label(repo, github_token, ISSUE_LABEL, "0e8a16", "Automated upstream Firebase/GCP update alert")
        ensure_label(repo, github_token, STATE_ISSUE_LABEL, "cfd3d7", "Persistent state for upstream-watch workflow")

    now_iso = utc_now_iso()
    opened_count = 0
    for entry in results:
        key = str(entry["item_key"])
        cand = candidates_by_key[key]
        decision = str(entry.get("decision") or "pending")
        should_issue = bool(entry.get("should_issue"))
        issue_number: int | None = None

        if should_issue:
            title = render_issue_title(cand)
            body = render_issue_body(cand, entry, tracked_files)
            if dry_run:
                print(f"[DRY-RUN] Would open issue: {title}")
                opened_count += 1
            else:
                created = gh_api(
                    repo,
                    github_token,
                    "/issues",
                    method="POST",
                    payload={"title": title, "body": body, "labels": [ISSUE_LABEL]},
                )
                issue_number = int(created["number"])
                opened_count += 1
                print(f"Opened issue #{issue_number}: {title}")

        prev = state_items.get(key) if isinstance(state_items.get(key), dict) else {}
        state_items[key] = {
            "source": cand.get("source"),
            "stable_id": cand.get("stable_id"),
            "content_hash": cand.get("content_hash"),
            "state": "issued" if should_issue else decision,
            "first_seen": prev.get("first_seen") or now_iso,
            "updated_at": now_iso,
            "issue_number": issue_number if issue_number is not None else prev.get("issue_number"),
            "note": str(entry.get("note") or "")[:120],
        }

    state["items"] = state_items
    state = prune_state(state)
    rendered_state = render_state_issue_body(state)

    if dry_run:
        print(f"[DRY-RUN] Would update state issue (existing={state_issue_number}) with {len(state['items'])} tracked item(s).")
    else:
        if state_issue_number is None:
            created_state = gh_api(
                repo,
                github_token,
                "/issues",
                method="POST",
                payload={
                    "title": STATE_ISSUE_TITLE,
                    "body": rendered_state,
                    "labels": [STATE_ISSUE_LABEL],
                },
            )
            num = int(created_state["number"])
            # Keep the state issue closed so it does not clutter open issues.
            gh_api(repo, github_token, f"/issues/{num}", method="PATCH", payload={"state": "closed"})
            print(f"Created and closed state issue #{num} with {len(state['items'])} tracked item(s).")
        else:
            gh_api(
                repo,
                github_token,
                f"/issues/{state_issue_number}",
                method="PATCH",
                payload={"body": rendered_state},
            )
            print(f"Updated state issue #{state_issue_number} with {len(state['items'])} tracked item(s).")

    print(f"Summary: opened={opened_count}, dry_run={dry_run}, tracked_items={len(state['items'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
