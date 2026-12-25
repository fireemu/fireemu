"""Anonymous credential fallback for Firebase Admin / Google Cloud clients inside fireemu runners.

The daemon sets `GOOGLE_APPLICATION_CREDENTIALS` to a `no-credentials.json` sentinel inside its own sandbox
directory so no function can pick up ambient host credentials. The sentinel holds placeholder `authorized_user`
values, because older Node Admin SDKs refuse a file without a credential type. A missing or empty `{}` file is
also a sentinel. Unlike the Node Admin SDK, Python's `firebase_admin.firestore.client()` calls
`google.auth.default()` even when `FIRESTORE_EMULATOR_HOST` is set. That raises `DefaultCredentialsError`
for an empty sentinel, and for the placeholder it would return credentials that try to refresh a token.

When the sandbox sentinel is active and at least one emulator host environment variable is set,
this hook returns `google.auth.credentials.AnonymousCredentials()` instead of reading the sentinel.
`AnonymousCredentials` never attaches an `Authorization` header and never contacts OAuth token
endpoints, preserving the no-ADC guarantee while letting emulator-targeted SDK clients initialize.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping

_EMULATOR_HOST_VARS = (
    "FIRESTORE_EMULATOR_HOST",
    "FIREBASE_DATABASE_EMULATOR_HOST",
    "FIREBASE_AUTH_EMULATOR_HOST",
    "FIREBASE_STORAGE_EMULATOR_HOST",
    "PUBSUB_EMULATOR_HOST",
    "STORAGE_EMULATOR_HOST",
)


# What the daemon writes to `no-credentials.json`.
_PLACEHOLDER = {
    "type": "authorized_user",
    "client_id": "fireemu-emulator",
    "client_secret": "fireemu-emulator",
    "refresh_token": "fireemu-emulator",
}
_SENTINEL_LIMIT = 256


def _is_sentinel_file(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            raw = f.read(_SENTINEL_LIMIT + 1)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if len(raw) > _SENTINEL_LIMIT:
        return False
    if not raw.strip():
        return True
    try:
        value = json.loads(raw)
    except ValueError:
        return False
    return value in ({}, _PLACEHOLDER)


def _should_install(environ: Mapping[str, str]) -> bool:
    creds = environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not creds:
        return False
    if os.path.basename(creds) != "no-credentials.json":
        return False
    if not _is_sentinel_file(creds):
        return False
    return any(bool(environ.get(var)) for var in _EMULATOR_HOST_VARS)


def _project_id(environ: Mapping[str, str]) -> str | None:
    return (
        environ.get("GOOGLE_CLOUD_PROJECT")
        or environ.get("GCLOUD_PROJECT")
        or environ.get("GOOGLE_CLOUD_QUOTA_PROJECT")
    )


def install_from_environment(environ: Mapping[str, str]) -> bool:
    """Install the anonymous credential fallback when running in the fireemu no-ADC sandbox."""
    if not _should_install(environ):
        return False
    try:
        import google.auth
        from google.auth.credentials import AnonymousCredentials
    except ImportError:
        return False

    if getattr(google.auth.default, "_fireemu_anonymous_fallback", False):
        return True

    original_default = google.auth.default

    def _wrapped_default(*args, **kwargs):
        if _should_install(os.environ):
            return AnonymousCredentials(), _project_id(os.environ)
        return original_default(*args, **kwargs)

    _wrapped_default._fireemu_anonymous_fallback = True  # type: ignore[attr-defined]
    google.auth.default = _wrapped_default

    # firebase_admin.credentials imports google.auth at module level and calls google.auth.default()
    # inside ApplicationDefault.get_credential(), so patching google.auth.default covers both
    # firebase_admin and direct google-cloud-* clients.
    return True
