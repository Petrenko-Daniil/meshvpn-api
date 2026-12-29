#!/usr/bin/env bash
set -euo pipefail

# Reproducible release builder for MeshVPN Admin API (static linux/amd64) + Admin UI dist.
#
# Required environment variable:
#   ADMIN_UI_DIST   Path to the built Admin UI dist directory (must contain index.html).
#
# Optional environment variables:
#   OUT_DIR            Output directory for release archive and SHA256SUMS (default: <repo>/bin/release)
#   ARCHIVE_NAME       Output archive filename (default: meshvpn-admin-release-linux-amd64.tar.gz)
#   SOURCE_DATE_EPOCH  Unix timestamp for reproducible tar mtimes (default: git commit time or 0)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -z "${ADMIN_UI_DIST:-}" ]]; then
  echo "error: ADMIN_UI_DIST is required and must point to the Admin UI dist directory" >&2
  exit 1
fi

if [[ ! -d "${ADMIN_UI_DIST}" || ! -f "${ADMIN_UI_DIST}/index.html" ]]; then
  echo "error: ADMIN_UI_DIST (${ADMIN_UI_DIST}) must be an existing directory containing index.html" >&2
  exit 1
fi

OUT_DIR="${OUT_DIR:-${ROOT_DIR}/bin/release}"
ARCHIVE_NAME="${ARCHIVE_NAME:-meshvpn-admin-release-linux-amd64.tar.gz}"

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if command -v git >/dev/null 2>&1 && git -C "${ROOT_DIR}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "${ROOT_DIR}" log -1 --format=%ct 2>/dev/null || echo 0)"
  else
    SOURCE_DATE_EPOCH=0
  fi
fi

export LC_ALL=C
export TZ=UTC
export GOWORK="${GOWORK:-off}"
export GOFLAGS="${GOFLAGS:--mod=readonly}"

STAGE_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/ui" "${STAGE_DIR}/deploy" "${OUT_DIR}"

echo "Building static linux/amd64 API binary..."
(
  cd "${ROOT_DIR}"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags='-s -w -buildid=' -o "${STAGE_DIR}/bin/meshvpn-admin-api" .
)

echo "Staging Admin UI dist from ${ADMIN_UI_DIST}..."
cp -R "${ADMIN_UI_DIST}/." "${STAGE_DIR}/ui/"

echo "Staging deploy templates..."
cp "${SCRIPT_DIR}/README.md" "${STAGE_DIR}/deploy/README.md"
cp "${SCRIPT_DIR}/env.example" "${STAGE_DIR}/deploy/env.example"
cp "${SCRIPT_DIR}/reverb.env.example" "${STAGE_DIR}/deploy/reverb.env.example"
cp -R "${SCRIPT_DIR}/systemd" "${STAGE_DIR}/deploy/systemd"
cp -R "${SCRIPT_DIR}/caddy" "${STAGE_DIR}/deploy/caddy"

# Normalize permissions so umask differences never affect archive hashes.
find "${STAGE_DIR}" -type d -exec chmod 0755 {} +
find "${STAGE_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 "${STAGE_DIR}/bin/meshvpn-admin-api"

# Record per-file SHA-256 checksums inside the archive in sorted order.
(
  cd "${STAGE_DIR}"
  find . -type f ! -name 'SHA256SUMS' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum > "${STAGE_DIR}/SHA256SUMS"
  chmod 0644 "${STAGE_DIR}/SHA256SUMS"
)

ARCHIVE_PATH="${OUT_DIR}/${ARCHIVE_NAME}"
TMP_ARCHIVE="${OUT_DIR}/.${ARCHIVE_NAME}.tmp.$$"

echo "Creating reproducible archive ${ARCHIVE_PATH}..."
tar \
  --sort=name \
  --mtime="@${SOURCE_DATE_EPOCH}" \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  -C "${STAGE_DIR}" \
  -cf - . \
  | gzip -n > "${TMP_ARCHIVE}"

mv -f "${TMP_ARCHIVE}" "${ARCHIVE_PATH}"

(
  cd "${OUT_DIR}"
  sha256sum "${ARCHIVE_NAME}" > SHA256SUMS
)

echo "Build complete:"
cat "${OUT_DIR}/SHA256SUMS"
