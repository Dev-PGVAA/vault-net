#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "package-macos-dmg.sh must be run on macOS (requires hdiutil and AppKit toolchain)." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="${VERSION:-$(git describe --tags --exact-match 2>/dev/null || echo "dev")}"
TARGET_ARCH="${TARGET_ARCH:-$(go env GOARCH)}"
APP_DIR="${APP_DIR:-$ROOT/dist/VaultNet.app}"
DMG_NAME="VaultNet-${VERSION}-macos-${TARGET_ARCH}.dmg"
DMG_PATH="$ROOT/dist/$DMG_NAME"

if [ "${USE_EXISTING_APP:-0}" != "1" ]; then
  SKIP_INSTALL=1 TARGET_ARCH="$TARGET_ARCH" APP_DIR="$APP_DIR" "$ROOT/scripts/package-macos-app.sh"
fi

if [ ! -d "$APP_DIR" ]; then
  echo "Expected app bundle at $APP_DIR" >&2
  exit 1
fi

STAGING="$(mktemp -d "${TMPDIR:-/tmp}/vaultnet-dmg.XXXXXX")"
trap 'rm -rf "$STAGING"' EXIT

echo "Staging DMG contents for $DMG_NAME..."
cp -R "$APP_DIR" "$STAGING/VaultNet.app"
ln -s /Applications "$STAGING/Applications"

mkdir -p "$ROOT/dist"
rm -f "$DMG_PATH"

echo "Creating compressed disk image: $DMG_PATH"
hdiutil create \
  -volname "VaultNet" \
  -srcfolder "$STAGING" \
  -ov \
  -format UDZO \
  -imagekey zlib-level=9 \
  "$DMG_PATH"

echo "DMG ready: $DMG_PATH"
shasum -a 256 "$DMG_PATH"
