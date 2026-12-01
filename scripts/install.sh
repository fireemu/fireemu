#!/bin/sh
# Fireemu standalone binary installer (POSIX sh).
# Downloads the prebuilt release archive from GitHub Releases, verifies its SHA-256
# checksum against SHA256SUMS, extracts the daemon alongside its bundled Functions
# runners, and symlinks `fireemu` into FIREEMU_BIN_DIR.
#
# Environment variables:
#   FIREEMU_VERSION             Release version (e.g. "0.74.0" or "v0.74.0") or "latest" (default)
#   FIREEMU_INSTALL_DIR         Installation root (default: "$HOME/.local/share/fireemu")
#   FIREEMU_BIN_DIR             Symlink directory on PATH (default: "$HOME/.local/bin")
#   FIREEMU_REPO                GitHub repository (default: "fireemu/fireemu")
#   FIREEMU_DOWNLOAD_BASE_URL   Override base URL (default: "https://github.com/$FIREEMU_REPO/releases")
#   FIREEMU_VERIFY_ATTESTATION  Set to "1" to also run `gh attestation verify`

set -eu

REPO="${FIREEMU_REPO:-fireemu/fireemu}"
REQUESTED_VERSION="${FIREEMU_VERSION:-latest}"
INSTALL_ROOT="${FIREEMU_INSTALL_DIR:-$HOME/.local/share/fireemu}"
BIN_DIR="${FIREEMU_BIN_DIR:-$HOME/.local/bin}"
BASE_URL="${FIREEMU_DOWNLOAD_BASE_URL:-https://github.com/${REPO}/releases}"
VERIFY_ATTESTATION="${FIREEMU_VERIFY_ATTESTATION:-0}"

fail() {
  printf 'fireemu-install: error: %s\n' "$1" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

validate_repo() {
  case "$1" in
    */*)
      owner="${1%%/*}"
      name="${1#*/}"
      case "$name" in */*) fail "invalid FIREEMU_REPO: $1" ;; esac
      [ -n "$owner" ] && [ -n "$name" ] || fail "invalid FIREEMU_REPO: $1"
      case "$owner$name" in
        *[!A-Za-z0-9._-]*) fail "invalid FIREEMU_REPO: $1" ;;
      esac
      ;;
    *) fail "invalid FIREEMU_REPO: $1" ;;
  esac
}

validate_version() {
  v="$1"
  [ -n "$v" ] || fail "empty version"
  case "$v" in
    *[!0-9A-Za-z.+-]*|*..*|/*|*/) fail "invalid version: $v" ;;
  esac
  # Must start with MAJOR.MINOR.PATCH
  case "$v" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "invalid semver version: $v" ;;
  esac
}

detect_platform() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"

  case "$os_raw" in
    Darwin) os="darwin" ;;
    Linux) os="linux" ;;
    *) fail "unsupported operating system: $os_raw (use install.ps1 on Windows)" ;;
  esac

  case "$arch_raw" in
    x86_64|amd64) arch="x64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) fail "unsupported CPU architecture: $arch_raw" ;;
  esac

  printf '%s-%s' "$os" "$arch"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "neither sha256sum nor shasum is installed"
  fi
}

resolve_latest_version() {
  # Follow redirect header from /releases/latest to avoid GitHub API rate limits.
  headers="$(curl -fsSI "${BASE_URL}/latest" 2>/dev/null || true)"
  tag="$(printf '%s\n' "$headers" | tr -d '\r' | awk 'tolower($1) == "location:" { print $2 }' | tail -n 1 | sed -n 's|.*/tag/\([^/?#]*\).*|\1|p')"
  if [ -z "$tag" ]; then
    # Fallback to GitHub Releases API when BASE_URL is default GitHub.
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    tag="$(curl -fsSL "$api_url" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  fi
  [ -n "$tag" ] || fail "failed to resolve latest release version from ${BASE_URL}/latest"
  printf '%s' "${tag#v}"
}

need_cmd curl
need_cmd tar
need_cmd awk
need_cmd sed
validate_repo "$REPO"

PLATFORM="$(detect_platform)"

if [ "$REQUESTED_VERSION" = "latest" ]; then
  VERSION="$(resolve_latest_version)"
else
  VERSION="${REQUESTED_VERSION#v}"
fi
validate_version "$VERSION"

TAG="v${VERSION}"
ARCHIVE="fireemu-${VERSION}-${PLATFORM}.tar.gz"
ARCHIVE_URL="${BASE_URL}/download/${TAG}/${ARCHIVE}"
CHECKSUMS_URL="${BASE_URL}/download/${TAG}/SHA256SUMS"

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/fireemu-install.XXXXXX")"
cleanup() {
  rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT INT TERM

printf 'Downloading %s (%s)...\n' "$ARCHIVE" "$TAG"
curl -fsSL "$ARCHIVE_URL" -o "${TMPDIR_WORK}/${ARCHIVE}" || fail "failed to download ${ARCHIVE_URL}"
curl -fsSL "$CHECKSUMS_URL" -o "${TMPDIR_WORK}/SHA256SUMS" || fail "failed to download ${CHECKSUMS_URL}"

EXPECTED_SHA="$(awk -v target="$ARCHIVE" '$2 == target || $2 == "*" target { print $1; exit }' "${TMPDIR_WORK}/SHA256SUMS")"
[ -n "$EXPECTED_SHA" ] || fail "checksum entry for ${ARCHIVE} not found in SHA256SUMS"

ACTUAL_SHA="$(sha256_file "${TMPDIR_WORK}/${ARCHIVE}")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  fail "SHA-256 checksum mismatch for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi
printf 'Verified SHA-256 checksum (%s).\n' "$ACTUAL_SHA"

if [ "$VERIFY_ATTESTATION" = "1" ]; then
  need_cmd gh
  gh attestation verify "${TMPDIR_WORK}/${ARCHIVE}" --repo "$REPO"
fi

EXTRACT_DIR="${TMPDIR_WORK}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "${TMPDIR_WORK}/${ARCHIVE}" -C "$EXTRACT_DIR"

SRC_ROOT="${EXTRACT_DIR}/${PLATFORM}"
[ -f "${SRC_ROOT}/bin/fireemu" ] || fail "archive layout mismatch: ${PLATFORM}/bin/fireemu not found"

mkdir -p "$INSTALL_ROOT" "$BIN_DIR"
INSTALL_ROOT="$(cd "$INSTALL_ROOT" && pwd)"
TARGET_DIR="${INSTALL_ROOT}/${VERSION}"
STAGE_DIR="${INSTALL_ROOT}/.stage-${VERSION}-$$"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"
cp -R "${SRC_ROOT}/." "$STAGE_DIR/"
chmod 0755 "${STAGE_DIR}/bin/fireemu"

rm -rf "$TARGET_DIR"
mv "$STAGE_DIR" "$TARGET_DIR"
ln -sf "${TARGET_DIR}/bin/fireemu" "${BIN_DIR}/fireemu"

printf 'Installed fireemu %s to %s\n' "$VERSION" "${BIN_DIR}/fireemu"
case ":${PATH:-}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    printf '\nAdd %s to your PATH:\n  export PATH="%s:$PATH"\n' "$BIN_DIR" "$BIN_DIR"
    ;;
esac
