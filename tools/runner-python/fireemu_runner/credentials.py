"""Anonymous credential fallback for Firebase Admin / Google Cloud clients inside fireemu runners.

The daemon sets `GOOGLE_APPLICATION_CREDENTIALS` to a non-existent or empty `{}` `no-credentials.json`
sentinel inside an empty sandbox directory so no function can pick up ambient host credentials or talk to real
Google APIs. Unlike the Node Admin SDK, Python's `firebase_admin.firestore.client()` calls
`google.auth.default()` even when `FIRESTORE_EMULATOR_HOST` is set, raising
`DefaultCredentialsError`.

When the sandbox sentinel is active and at least one emulator host environment variable is set,
this hook falls back to `google.auth.credentials.AnonymousCredentials()` on `DefaultCredentialsError`.
`AnonymousCredentials` never attaches an `Authorization` header and never contacts OAuth token
endpoints, preserving the no-ADC guarantee while letting emulator-targeted SDK clients initialize.
"""

from __future__ import annotations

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


def _is_empty_sentinel_file(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            raw = f.read(65)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if len(raw) > 64:
        return False
    return raw.strip() in (b"", b"{}")


def _should_install(environ: Mapping[str, str]) -> bool:
    creds = environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not creds:
        return False
    if os.path.basename(creds) != "no-credentials.json":
        return False
    if os.path.exists(creds) and not _is_empty_sentinel_file(creds):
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
        from google.auth.exceptions import DefaultCredentialsError
    except ImportError:
        return False

    if getattr(google.auth.default, "_fireemu_anonymous_fallback", False):
        return True

    original_default = google.auth.default

    def _wrapped_default(*args, **kwargs):
        try:
            return original_default(*args, **kwargs)
        except DefaultCredentialsError:
            if _should_install(os.environ):
                return AnonymousCredentials(), _project_id(os.environ)
            raise

    _wrapped_default._fireemu_anonymous_fallback = True  # type: ignore[attr-defined]
    google.auth.default = _wrapped_default

    # firebase_admin.credentials imports google.auth at module level and calls google.auth.default()
    # inside ApplicationDefault.get_credential(), so patching google.auth.default covers both
    # firebase_admin and direct google-cloud-* clients.
    return True
