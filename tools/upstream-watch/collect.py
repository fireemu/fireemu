#!/usr/bin/env python3
"""Collect upstream Firebase/GCP release notes and deterministic firebase-tools diffs.

Runs with read-only permissions (no AI credentials). Emits:
  - candidates.json: items to triage/issue (new + carried-over pending/failed + deterministic diffs)
  - state-snapshot.json: current bot-authored state issue snapshot
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from common import (
    ALLOWED_PUBLIC_HOSTS,
    BOOTSTRAP_LOOKBACK_DAYS,
    HttpFetchError,
    empty_state,
    fetch_bot_state_issue,
    http_request,
    make_item_key,
    normalize_text,
    sha256_hex,
    utc_now_iso,
)

GCP_ATOM_FEEDS: list[tuple[str, str]] = [
    ("gcp-firestore", "https://docs.cloud.google.com/feeds/fs-release-notes.xml"),
    ("gcp-functions", "https://docs.cloud.google.com/feeds/cloud-functions-release-notes.xml"),
    ("gcp-pubsub", "https://docs.cloud.google.com/feeds/pubsub-release-notes.xml"),
    ("gcp-storage", "https://docs.cloud.google.com/feeds/storage-release-notes.xml"),
    ("gcp-run", "https://docs.cloud.google.com/feeds/run-release-notes.xml"),
    ("gcp-eventarc", "https://docs.cloud.google.com/feeds/eventarc-release-notes.xml"),
    ("gcp-datastore", "https://docs.cloud.google.com/feeds/datastore-release-notes.xml"),
    ("gcp-tasks", "https://docs.cloud.google.com/feeds/cloud-tasks-release-notes.xml"),
    ("gcp-scheduler", "https://docs.cloud.google.com/feeds/cloudscheduler-release-notes.xml"),
]

FIREBASE_RELEASES_URL = "https://firebase.google.com/support/releases"
RTDB_LIMITS_URL = "https://firebase.google.com/docs/database/usage/limits"
FIREBASE_TOOLS_RELEASES_API = "https://api.github.com/repos/firebase/firebase-tools/releases?per_page=10"

# Keywords that indicate a deterministic breaking/runtime change in firebase-tools releases.
DETERMINISTIC_RELEASE_PATTERNS = [
    re.compile(r"\[BREAKING\]", re.IGNORECASE),
    re.compile(r"\bBREAKING CHANGE\b", re.IGNORECASE),
    re.compile(r"\bJava\s+(?:1[7-9]|2\d|3\d)\b", re.IGNORECASE),
    re.compile(r"\bNode(?:\.js)?\s+(?:18|20|22|24|26|28)\b", re.IGNORECASE),
]


def strip_html(raw: str) -> str:
    text = re.sub(r"<script[^>]*>.*?</script>", " ", raw, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    return normalize_text(html.unescape(text))


def parse_iso_date(raw: str) -> datetime | None:
    if not raw:
        return None
    s = raw.strip()
    for candidate in (s, s.replace("Z", "+00:00")):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    for fmt in ("%B %d, %Y", "%b %d, %Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def parse_gcp_atom(source: str, xml_bytes: bytes, max_entries: int = 15) -> list[dict[str, Any]]:
    """Parse a GCP Atom release notes feed. Fails loudly if 0 entries parsed."""
    root = ET.fromstring(xml_bytes)
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    entries = root.findall("atom:entry", ns)
    if not entries:
        raise ValueError(f"{source}: parsed 0 Atom entries")
    out: list[dict[str, Any]] = []
    for entry in entries[:max_entries]:
        entry_id = (entry.findtext("atom:id", default="", namespaces=ns) or "").strip()
        title = normalize_text(entry.findtext("atom:title", default="", namespaces=ns) or "")
        updated = (entry.findtext("atom:updated", default="", namespaces=ns) or "").strip()
        content = entry.findtext("atom:content", default="", namespaces=ns) or ""
        summary = entry.findtext("atom:summary", default="", namespaces=ns) or ""
        body_text = strip_html(content or summary)
        link_url = ""
        for link in entry.findall("atom:link", ns):
            href = (link.attrib.get("href") or "").strip()
            if href.startswith("https://"):
                link_url = href
                break
        if not entry_id:
            entry_id = sha256_hex(f"{source}|{updated}|{title}|{body_text[:400]}")[:24]
        out.append(
            {
                "source": source,
                "stable_id": entry_id,
                "title": title or f"{source} update ({updated[:10]})",
                "url": link_url,
                "published_at": updated,
                "content_hash": sha256_hex(f"{title}\n{body_text}"),
                "body": body_text[:4000],
                "deterministic_must_issue": False,
                "deterministic_reason": "",
            }
        )
    return out


def parse_firebase_releases_html(html_text: str, max_entries: int = 25) -> list[dict[str, Any]]:
    """Parse https://firebase.google.com/support/releases HTML by h2 (date) and h3 (product).

    Uses content-based stable IDs (not sequential h3 id attributes) and excludes Firebase CLI
    entries (already covered by firebase-tools GitHub Releases).
    """
    # Split by <h2>...</h2> headings representing release dates.
    h2_pattern = re.compile(r"<h2[^>]*>(.*?)</h2>", flags=re.DOTALL | re.IGNORECASE)
    h3_pattern = re.compile(r"<h3[^>]*>(.*?)</h3>", flags=re.DOTALL | re.IGNORECASE)
    h2_matches = list(h2_pattern.finditer(html_text))
    if not h2_matches:
        raise ValueError("firebase-releases: parsed 0 h2 date headings")

    items: list[dict[str, Any]] = []
    for idx, m in enumerate(h2_matches):
        date_label = strip_html(m.group(1))
        dt = parse_iso_date(date_label)
        if dt is None:
            continue
        date_iso = dt.strftime("%Y-%m-%d")
        section_start = m.end()
        section_end = h2_matches[idx + 1].start() if idx + 1 < len(h2_matches) else len(html_text)
        section_html = html_text[section_start:section_end]
        h3_matches = list(h3_pattern.finditer(section_html))
        for j, h3 in enumerate(h3_matches):
            product = strip_html(h3.group(1))
            if not product:
                continue
            # Exclude Firebase CLI entries; covered deterministically by firebase-tools releases.
            if re.match(r"^Firebase\s+CLI\b", product, flags=re.IGNORECASE):
                continue
            body_start = h3.end()
            body_end = h3_matches[j + 1].start() if j + 1 < len(h3_matches) else len(section_html)
            body_text = strip_html(section_html[body_start:body_end])
            if not body_text:
                continue
            body_hash = sha256_hex(f"{date_iso}|{product}|{body_text}")
            items.append(
                {
                    "source": "firebase-releases",
                    "stable_id": f"{date_iso}:{sha256_hex(product + '|' + body_text)[:16]}",
                    "title": f"Firebase Release Notes ({date_iso}): {product}",
                    "url": FIREBASE_RELEASES_URL,
                    "published_at": f"{date_iso}T00:00:00Z",
                    "content_hash": body_hash,
                    "body": body_text[:4000],
                    "deterministic_must_issue": False,
                    "deterministic_reason": "",
                }
            )
            if len(items) >= max_entries:
                return items
    if not items:
        raise ValueError("firebase-releases: parsed 0 product release entries")
    return items


def parse_firebase_tools_releases(releases_json: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not releases_json:
        raise ValueError("firebase-tools: GitHub Releases API returned 0 releases")
    out: list[dict[str, Any]] = []
    for rel in releases_json:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        if not tag:
            continue
        name = str(rel.get("name") or tag).strip()
        url = str(rel.get("html_url") or "").strip()
        published = str(rel.get("published_at") or "").strip()
        body = str(rel.get("body") or "").strip()
        reasons = [p.pattern for p in DETERMINISTIC_RELEASE_PATTERNS if p.search(body)]
        out.append(
            {
                "source": "firebase-tools",
                "stable_id": tag,
                "title": f"firebase-tools {tag}: {name}" if name != tag else f"firebase-tools {tag}",
                "url": url,
                "published_at": published,
                "content_hash": sha256_hex(f"{tag}\n{body}"),
                "body": release_body(body),
                "deterministic_must_issue": bool(reasons),
                "deterministic_reason": f"Matched breaking/runtime pattern(s): {', '.join(reasons)}" if reasons else "",
            }
        )
    if not out:
        raise ValueError("firebase-tools: 0 non-draft releases parsed")
    return out


def release_body(body: str) -> str:
    """Keep important lines in the first 3,000 characters read by triage."""
    if len(body) <= 3000:
        return body

    def priority(line: str) -> int:
        if "[breaking]" in line.lower():
            return 0
        return 1 if "emulator" in line.lower() else 2

    ordered = "\n".join(sorted(body.split("\n"), key=priority))
    if len(body) <= 8000:
        return ordered
    marker = f"\n[TRUNCATED: original {len(body)} chars]"
    return ordered[:8000 - len(marker)] + marker


def parse_downloadable_emulator_info(info: dict[str, Any]) -> dict[str, str]:
    """Read release artifacts, ignoring UI snapshots and retaining platform-specific versions."""
    required = {"firestore", "database", "pubsub", "storage", "ui"}
    versions: dict[str, str] = {}

    def add(name: str, entry: Any) -> None:
        version = entry.get("version") if isinstance(entry, dict) else None
        if isinstance(version, str) and version.strip():
            versions[name] = version.strip()

    if isinstance(info, dict):
        for name in required:
            entry = info.get(name)
            if name == "ui" and isinstance(entry, dict):
                entry = entry.get("main", entry)
            add(name, entry)
        platforms = info.get("dataconnect")
        if isinstance(platforms, dict):
            for platform, entry in platforms.items():
                add(f"dataconnect.{platform}", entry)
    if not versions:
        raise ValueError("downloadableEmulatorInfo.json: parsed 0 emulators")
    missing = required.difference(versions)
    if missing:
        raise ValueError(f"downloadableEmulatorInfo.json: missing required versions for {', '.join(sorted(missing))}")
    return versions


# What a release note says when a Java major is no longer enough, not when it names one.
_JAVA = r"(?:Java|OpenJDK|JDK|JRE)"
_JAVA_MAJOR = r"`?(\d{2})\b(?!\.\d)"
_JAVA_REQUIREMENTS = [
    re.compile(pattern, re.I)
    for pattern in (
        rf"\brequires?[ \t]+(?:at least[ \t]+|a minimum of[ \t]+)?{_JAVA}(?:[ \t]+(?:JRE|JDK|runtime|version))*[ \t]+{_JAVA_MAJOR}",
        rf"\b{_JAVA}(?:[ \t]+version)?[ \t]+{_JAVA_MAJOR}`?(?:[ \t]+or[ \t]+\w+)?[ \t]+is[ \t]+(?:now[ \t]+)?required\b",
        rf"\b{_JAVA}\b.{{0,80}}?\bprior[ \t]+to[ \t]+(?:version[ \t]+)?{_JAVA_MAJOR}",
        rf"\b(?:removed|removes|dropped|drops|no longer)\b.{{0,80}}?\b{_JAVA}\b.{{0,40}}?\b(?:below|before|(?:older|earlier|lower)[ \t]+than)[ \t]+{_JAVA_MAJOR}",
        rf"\bminimum\b.{{0,80}}?\b{_JAVA}\b.{{0,80}}?\b{_JAVA_MAJOR}",
        rf"\b{_JAVA}(?:[ \t]+version)?[ \t]+{_JAVA_MAJOR}`?[ \t]+or[ \t]+(?:higher|later|newer|above)\b",
    )
]
# A sentence that announces a later change, advises, adds a version or fixes a defect requires nothing.
_NO_JAVA_REQUIREMENT = re.compile(
    r"^\W*(?:deprecat|fix(?:e[sd])?\b|(?:please[ \t]+)?(?:upgrade|update)[ \t]+to\b)|\b(?:is|are|now)[ \t]+deprecated\b"
    r"|\badd(?:s|ed)?[ \t]+support\b|\bwill\b|\brecommend", re.I)


def java_requirement(releases: Sequence[dict[str, Any]]) -> int | None:
    """The highest Java major that a complete stable release note makes mandatory, earlier releases of the window included."""
    majors = []
    for release in releases:
        if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
            continue
        tag = release.get("tag_name")
        if not isinstance(tag, str) or not tag or "-" in tag:
            continue
        for sentence in re.split(r"[\r\n]+|(?<=[.!?])[ \t]+", str(release.get("body") or "")):
            if not _NO_JAVA_REQUIREMENT.search(sentence):
                majors.extend(int(match[1]) for pattern in _JAVA_REQUIREMENTS for match in pattern.finditer(sentence))
    return max(majors, default=None)


def collect_deterministic_contract_diff(
    repo_root: Path,
    latest_tag: str,
    github_token: str | None,
    releases: Sequence[dict[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Deterministically compare upstream firebase-tools package.json & downloadableEmulatorInfo.json
    against spec/compatibility/contract.json and workflow runtime versions."""
    contract_path = repo_root / "spec/compatibility/contract.json"
    if not contract_path.exists():
        return []
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    baseline = contract.get("baseline") or {}
    local_bundled: dict[str, str] = {}
    for entry in baseline.get("bundledEmulators") or []:
        emu = str(entry.get("emulator") or "").removesuffix(".main")
        ver = str(entry.get("version") or "")
        if emu and ver and emu not in local_bundled:
            local_bundled[emu] = ver

    headers: dict[str, str] = {}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    pkg_url = f"https://raw.githubusercontent.com/firebase/firebase-tools/{latest_tag}/package.json"
    _, _, pkg_raw, _ = http_request(pkg_url, headers=headers, allowed_hosts=ALLOWED_PUBLIC_HOSTS, allow_redirects=False)
    pkg = json.loads(pkg_raw.decode("utf-8"))
    upstream_node = str((pkg.get("engines") or {}).get("node") or "")

    dl_url = f"https://raw.githubusercontent.com/firebase/firebase-tools/{latest_tag}/src/emulator/downloadableEmulatorInfo.json"
    _, _, dl_raw, _ = http_request(dl_url, headers=headers, allowed_hosts=ALLOWED_PUBLIC_HOSTS, allow_redirects=False)
    upstream_bundled = parse_downloadable_emulator_info(json.loads(dl_raw))

    diffs: list[str] = []
    for emu, up_ver in sorted(upstream_bundled.items()):
        cur_ver = local_bundled.get(emu)
        if cur_ver and cur_ver != up_ver:
            diffs.append(f"- Bundled emulator `{emu}`: contract baseline `{cur_ver}` -> upstream `{up_ver}`")

    # Check Java/Node versions in benchmark-latest.yml
    bench_wf = repo_root / ".github/workflows/benchmark-latest.yml"
    local_node_majors: list[int] = []
    if bench_wf.exists():
        text = bench_wf.read_text(encoding="utf-8")
        local_java = [int(m) for m in re.findall(r"""^[ \t]*java-version:[ \t]*['"]?(\d+)""", text, re.M)]
        required_java = java_requirement(releases)
        if required_java and local_java and required_java > min(local_java):
            diffs.append(
                f"- `firebase-tools` release notes require Java {required_java}, "
                f"while `benchmark-latest.yml` uses Java {min(local_java)}"
            )
        for m in re.finditer(r"node-version:\s*['\"]?(\d+)", text):
            local_node_majors.append(int(m.group(1)))
    if upstream_node and local_node_majors:
        req_match = re.search(r">=\s*(\d+)", upstream_node)
        if req_match and int(req_match.group(1)) > min(local_node_majors):
            diffs.append(
                f"- `firebase-tools` `engines.node` requires `{upstream_node}`, "
                f"while `benchmark-latest.yml` uses Node {min(local_node_majors)}"
            )

    if not diffs:
        return []

    body = (
        f"Deterministic contract diff detected for `firebase-tools` `{latest_tag}` "
        f"(contract baseline: `{baseline.get('version', 'unknown')}`):\n\n"
        + "\n".join(diffs)
    )
    diff_hash = sha256_hex(body)
    return [
        {
            "source": "firebase-tools-contract-diff",
            "stable_id": f"{latest_tag}:{diff_hash[:12]}",
            "title": f"firebase-tools {latest_tag} bundled emulator / runtime requirement diff",
            "url": f"https://github.com/firebase/firebase-tools/releases/tag/{latest_tag}",
            "published_at": utc_now_iso(),
            "content_hash": diff_hash,
            "body": body,
            "deterministic_must_issue": True,
            "deterministic_reason": "Bundled emulator JAR or Node/Java runtime requirement changed vs repo baseline",
        }
    ]


def collect_rtdb_limits_hash() -> dict[str, Any]:
    _, resp_headers, raw, final_url = http_request(
        RTDB_LIMITS_URL,
        allowed_hosts=ALLOWED_PUBLIC_HOSTS,
        allow_redirects=True,
    )
    ct = resp_headers.get("content-type", "")
    if "text/html" not in ct.lower():
        raise ValueError(f"rtdb-limits: unexpected Content-Type {ct!r}")
    text = strip_html(raw.decode("utf-8", errors="replace"))
    if len(text) < 500:
        raise ValueError("rtdb-limits: extracted page text suspiciously short")
    digest = sha256_hex(text)
    return {
        "source": "firebase-rtdb-limits",
        "stable_id": f"limits:{digest[:16]}",
        "title": "Firebase Realtime Database usage limits page updated",
        "url": final_url,
        "published_at": utc_now_iso(),
        "content_hash": digest,
        "body": text[:4000],
        "deterministic_must_issue": False,
        "deterministic_reason": "",
    }


def filter_candidates(
    collected: list[dict[str, Any]],
    state: dict[str, Any],
    *,
    is_bootstrap: bool,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Filter collected items against persistent state.

    - Pending/failed items are always carried over (no time-window expiry).
    - Terminal items (irrelevant/handled/issued) with unchanged content_hash are skipped.
    - On first bootstrap (no state issue yet), apply BOOTSTRAP_LOOKBACK_DAYS window.
      For page-hash sources like firebase-rtdb-limits on bootstrap, seed baseline silently
      unless deterministic_must_issue is true.
    """
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=BOOTSTRAP_LOOKBACK_DAYS)
    state_items = state.get("items") or {}
    candidates: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    for item in collected:
        key = make_item_key(item["source"], item["stable_id"])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        item = dict(item)
        item["item_key"] = key

        prev = state_items.get(key)
        if isinstance(prev, dict):
            prev_state = prev.get("state")
            prev_hash = prev.get("content_hash")
            if prev_state in ("pending", "failed"):
                candidates.append(item)
                continue
            if prev_state in ("irrelevant", "handled", "issued") and prev_hash == item["content_hash"]:
                continue
            # Content changed for an existing key -> re-evaluate
            candidates.append(item)
            continue

        # New unseen item
        if is_bootstrap and not item.get("deterministic_must_issue"):
            if item["source"] == "firebase-rtdb-limits":
                # Record baseline hash without opening a noisy bootstrap issue
                item["bootstrap_seed_only"] = True
                candidates.append(item)
                continue
            pub_dt = parse_iso_date(str(item.get("published_at") or ""))
            if pub_dt is not None and pub_dt < cutoff:
                continue
        candidates.append(item)

    return candidates


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect upstream Firebase/GCP changes.")
    parser.add_argument("--repo-root", default=".", help="Path to git repository root")
    parser.add_argument("--out-candidates", required=True, help="Output candidates JSON path")
    parser.add_argument("--out-state", required=True, help="Output state snapshot JSON path")
    parser.add_argument("--offline-state", default="", help="Optional local state JSON for testing")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    github_token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "fireemu/fireemu").strip()

    if args.offline_state:
        state_issue_number = None
        state = json.loads(Path(args.offline_state).read_text(encoding="utf-8"))
        is_bootstrap = False
    elif github_token:
        state_issue_number, state = fetch_bot_state_issue(repo, github_token)
        is_bootstrap = state_issue_number is None
    else:
        state_issue_number = None
        state = empty_state()
        is_bootstrap = True

    errors: list[str] = []
    collected: list[dict[str, Any]] = []

    # 1. firebase-tools GitHub Releases + deterministic contract diff
    try:
        gh_headers = {"Accept": "application/vnd.github+json"}
        if github_token:
            gh_headers["Authorization"] = f"Bearer {github_token}"
        _, _, rel_raw, _ = http_request(
            FIREBASE_TOOLS_RELEASES_API,
            headers=gh_headers,
            allowed_hosts=ALLOWED_PUBLIC_HOSTS,
            allow_redirects=False,
        )
        releases = json.loads(rel_raw)
        rel_items = parse_firebase_tools_releases(releases)
        collected.extend(rel_items)
        latest_stable = next((r["stable_id"] for r in rel_items if "-" not in r["stable_id"]), rel_items[0]["stable_id"])
        collected.extend(collect_deterministic_contract_diff(repo_root, latest_stable, github_token or None, releases))
    except Exception as exc:
        errors.append(f"firebase-tools: {exc}")

    # 2. Firebase Release Notes HTML
    try:
        _, resp_headers, html_raw, _ = http_request(
            FIREBASE_RELEASES_URL,
            allowed_hosts=ALLOWED_PUBLIC_HOSTS,
            allow_redirects=True,
        )
        ct = resp_headers.get("content-type", "")
        if "text/html" not in ct.lower():
            raise ValueError(f"unexpected Content-Type {ct!r}")
        collected.extend(parse_firebase_releases_html(html_raw.decode("utf-8", errors="replace")))
    except Exception as exc:
        errors.append(f"firebase-releases: {exc}")

    # 3. GCP Atom feeds
    for source, feed_url in GCP_ATOM_FEEDS:
        try:
            _, resp_headers, xml_raw, _ = http_request(
                feed_url,
                allowed_hosts=ALLOWED_PUBLIC_HOSTS,
                allow_redirects=True,
            )
            ct = resp_headers.get("content-type", "")
            if "xml" not in ct.lower() and "atom" not in ct.lower():
                raise ValueError(f"unexpected Content-Type {ct!r}")
            collected.extend(parse_gcp_atom(source, xml_raw))
        except Exception as exc:
            errors.append(f"{source}: {exc}")

    # 4. RTDB limits page hash
    try:
        collected.append(collect_rtdb_limits_hash())
    except Exception as exc:
        errors.append(f"firebase-rtdb-limits: {exc}")

    if errors:
        print("Upstream collection errors detected (failing loudly):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    candidates = filter_candidates(collected, state, is_bootstrap=is_bootstrap)
    Path(args.out_candidates).write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "collectedAt": utc_now_iso(),
                "isBootstrap": is_bootstrap,
                "candidates": candidates,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    Path(args.out_state).write_text(
        json.dumps(
            {
                "stateIssueNumber": state_issue_number,
                "state": state,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    print(f"Collected {len(collected)} upstream items; {len(candidates)} candidate(s) after state filtering.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
