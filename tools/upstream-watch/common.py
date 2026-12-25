#!/usr/bin/env python3
"""Shared utilities, HTTP hardening, state-issue codec, and sanitization for upstream-watch."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

STATE_ISSUE_TITLE = "[upstream-watch] state (do not edit)"
STATE_ISSUE_LABEL = "upstream-watch-state"
ISSUE_LABEL = "upstream-watch"
TRUSTED_BOT_LOGINS = frozenset({"github-actions[bot]", "app/github-actions"})
STATE_SCHEMA_VERSION = 1
STATE_MARKER_START = "<!-- upstream-watch-state:v1:start -->"
STATE_MARKER_END = "<!-- upstream-watch-state:v1:end -->"
ITEM_MARKER_PREFIX = "<!-- upstream-watch-item:"
ITEM_MARKER_SUFFIX = " -->"

DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB
DEFAULT_HTTP_TIMEOUT_SEC = 25
PRUNE_TERMINAL_DAYS = 180
BOOTSTRAP_LOOKBACK_DAYS = 14

ALLOWED_PUBLIC_HOSTS = frozenset(
    {
        "api.github.com",
        "raw.githubusercontent.com",
        "firebase.google.com",
        "docs.cloud.google.com",
        "cloud.google.com",
    }
)

ALLOWED_AI_HOSTS = frozenset(
    {
        "api.openai.com",
        "auth.openai.com",
        "api.anthropic.com",
    }
)


class HttpFetchError(RuntimeError):
    """Raised when an HTTP request fails or violates security invariants."""

    def __init__(self, message: str, status: int | None = None, body: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.body = body


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all HTTP redirects (prevents auth header leakage and SSRF pivot)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise HttpFetchError(f"HTTP redirect refused ({code})", status=code)


class AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allows HTTPS redirects only to explicitly allowlisted public hosts."""

    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urllib.parse.urlparse(newurl)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host not in self._allowed_hosts:
            raise HttpFetchError(f"Redirect to disallowed URL refused: {newurl}", status=code)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def validate_url(url: str, allowed_hosts: frozenset[str]) -> str:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in allowed_hosts:
        raise HttpFetchError(f"Disallowed URL: {url}")
    return url


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    allowed_hosts: frozenset[str],
    allow_redirects: bool = False,
    timeout: int = DEFAULT_HTTP_TIMEOUT_SEC,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[int, dict[str, str], bytes, str]:
    """Perform a hardened HTTPS request returning (status, lower-headers, body, final_url)."""
    validate_url(url, allowed_hosts)
    req_headers = {"User-Agent": "fireemu-upstream-watch/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    handler = AllowlistedRedirectHandler(allowed_hosts) if allow_redirects else NoRedirectHandler()
    opener = urllib.request.build_opener(handler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            final_url = resp.geturl()
            validate_url(final_url, allowed_hosts)
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise HttpFetchError(f"Response exceeded {max_bytes} bytes for {url}")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, raw, final_url
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
        raise HttpFetchError(f"HTTP {exc.code} for {url}: {err_body[:400]}", status=exc.code, body=err_body) from exc
    except urllib.error.URLError as exc:
        raise HttpFetchError(f"Network error for {url}: {exc.reason}") from exc


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip())


def make_item_key(source: str, stable_id: str) -> str:
    return f"{source}:{stable_id}"


def make_item_marker(item_key: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.:/-]", "_", item_key)
    return f"{ITEM_MARKER_PREFIX}{safe}{ITEM_MARKER_SUFFIX}"


def empty_state() -> dict[str, Any]:
    return {
        "schemaVersion": STATE_SCHEMA_VERSION,
        "updatedAt": utc_now_iso(),
        "items": {},
    }


def parse_state_issue_body(body: str) -> dict[str, Any]:
    """Parse JSON state block from the bot-authored state issue body."""
    m = re.search(
        re.escape(STATE_MARKER_START) + r"\s*```json\s*(.*?)\s*```\s*" + re.escape(STATE_MARKER_END),
        body,
        flags=re.DOTALL,
    )
    if not m:
        raise ValueError("State issue body is missing state JSON block")
    data = json.loads(m.group(1))
    if not isinstance(data, dict) or data.get("schemaVersion") != STATE_SCHEMA_VERSION:
        raise ValueError("Unsupported state issue schemaVersion")
    if not isinstance(data.get("items"), dict):
        raise ValueError("State issue items field is not an object")
    return data


def render_state_issue_body(state: dict[str, Any]) -> str:
    """Render state dict into the persistent state issue body."""
    state = dict(state)
    state["schemaVersion"] = STATE_SCHEMA_VERSION
    state["updatedAt"] = utc_now_iso()
    payload = json.dumps(state, indent=2, sort_keys=True)
    return (
        "Automated persistent state for `upstream-watch.yml`. Do not edit manually.\n\n"
        f"{STATE_MARKER_START}\n"
        "```json\n"
        f"{payload}\n"
        "```\n"
        f"{STATE_MARKER_END}\n"
    )


def prune_state(state: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """Prune terminal items older than PRUNE_TERMINAL_DAYS; never prune pending/failed."""
    now = now or datetime.now(timezone.utc)
    items = state.get("items", {})
    kept: dict[str, Any] = {}
    for key, rec in items.items():
        if not isinstance(rec, dict):
            continue
        status = rec.get("state")
        if status in ("pending", "failed"):
            kept[key] = rec
            continue
        ts_str = rec.get("updated_at") or rec.get("first_seen")
        keep = True
        if isinstance(ts_str, str):
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if (now - ts).days > PRUNE_TERMINAL_DAYS:
                    keep = False
            except ValueError:
                pass
        if keep:
            kept[key] = rec
    out = dict(state)
    out["items"] = kept
    return out


def fetch_bot_state_issue(repo: str, token: str) -> tuple[int | None, dict[str, Any]]:
    """Find and parse the single bot-authored state issue (open or closed), or return (None, empty_state())."""
    q = urllib.parse.urlencode({"labels": STATE_ISSUE_LABEL, "state": "all", "per_page": "20"})
    url = f"https://api.github.com/repos/{repo}/issues?{q}"
    _, _, raw, _ = http_request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        allowed_hosts=frozenset({"api.github.com"}),
        allow_redirects=False,
    )
    issues = json.loads(raw.decode("utf-8"))
    if not isinstance(issues, list):
        raise ValueError("Unexpected GitHub issues API response")
    bot_issues = [
        iss
        for iss in issues
        if isinstance(iss, dict)
        and "pull_request" not in iss
        and (iss.get("user") or {}).get("login") in TRUSTED_BOT_LOGINS
        and iss.get("title") == STATE_ISSUE_TITLE
    ]
    if not bot_issues:
        return None, empty_state()
    # Pick lowest issue number deterministically if duplicates exist.
    bot_issues.sort(key=lambda x: int(x["number"]))
    chosen = bot_issues[0]
    return int(chosen["number"]), parse_state_issue_body(str(chosen.get("body") or ""))


def sanitize_ai_text(text: str, max_len: int = 1200) -> str:
    """Sanitize untrusted AI-generated text before placing it into a GitHub Issue."""
    if not isinstance(text, str):
        return ""
    s = text.replace("\r\n", "\n").replace("\r", "\n")
    # Strip control chars except newline and tab.
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)
    # Remove HTML comments and tags.
    s = s.replace("<!--", "").replace("-->", "")
    s = re.sub(r"<[^>]+>", "", s)
    # Remove markdown images ![alt](url) -> alt
    s = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", s)
    # Strip markdown links [label](url) -> label (no URLs from AI)
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    # Strip raw URLs
    s = re.sub(r"\b(?:https?|ftp|file|data|javascript):[^\s)>\"']+", "[url-removed]", s, flags=re.IGNORECASE)
    # Defang @mentions (insert zero-width space after @)
    s = re.sub(r"(?<![A-Za-z0-9_])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))", "@\u200b\\1", s)
    # Defang cross-repo and local issue/PR references (#123, owner/repo#123, GH-123)
    s = re.sub(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(\d+)", "\\1#\u200b\\2", s)
    s = re.sub(r"(?<![A-Za-z0-9_])#(\d+)", "#\u200b\\1", s)
    s = re.sub(r"\bGH-(\d+)\b", "GH-\u200b\\1", s, flags=re.IGNORECASE)
    s = s.strip()
    if len(s) > max_len:
        s = s[: max_len - 3].rstrip() + "..."
    return s


def repo_tracked_files(repo_root: str) -> set[str]:
    """Return the set of git-tracked relative file paths in the repository."""
    out = subprocess.check_output(["git", "-C", repo_root, "ls-files"], text=True)
    return {line.strip() for line in out.splitlines() if line.strip()}


def filter_valid_repo_paths(paths: Any, tracked: set[str], limit: int = 8) -> list[str]:
    if not isinstance(paths, list):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for p in paths:
        if not isinstance(p, str):
            continue
        cleaned = p.strip().lstrip("./")
        if cleaned in tracked and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
            if len(result) >= limit:
                break
    return result


def env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}
