#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TARGET_ARCH="${TARGET_ARCH:-$(go env GOARCH)}"
case "$TARGET_ARCH" in
  arm64) CLANG_ARCH="arm64" ;;
  amd64) CLANG_ARCH="x86_64" ;;
  *)
    echo "Unsupported macOS TARGET_ARCH: $TARGET_ARCH (expected arm64 or amd64)" >&2
    exit 1
    ;;
esac

APP_DIR="${APP_DIR:-$ROOT/dist/VaultNet.app}"
CONTENTS="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS/MacOS"
RES_DIR="$CONTENTS/Resources"

if [ "${SKIP_UI_BUILD:-0}" != "1" ]; then
  echo "[1/5] Building embedded Web UI..."
  (cd "$ROOT/web" && pnpm build)
else
  echo "[1/5] Skipping Web UI build (SKIP_UI_BUILD=1)..."
fi

echo "[2/5] Building Go CLI (vaultnet) & Privileged Helper (vaultnet-helper) for darwin/$TARGET_ARCH..."
mkdir -p "$ROOT/bin"
CGO_ENABLED=0 GOOS=darwin GOARCH="$TARGET_ARCH" go build -trimpath -o "$ROOT/vaultnet" ./cmd/vaultnet
CGO_ENABLED=0 GOOS=darwin GOARCH="$TARGET_ARCH" go build -trimpath -o "$ROOT/bin/vaultnet-helper" ./cmd/vaultnet-helper

echo "[3/5] Compiling native macOS AppKit + WKWebView + Menu Bar executable (darwin/$TARGET_ARCH)..."
rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RES_DIR"
CGO_ENABLED=1 \
  GOOS=darwin \
  GOARCH="$TARGET_ARCH" \
  CGO_CFLAGS="-arch $CLANG_ARCH" \
  CGO_LDFLAGS="-arch $CLANG_ARCH" \
  go build -trimpath -o "$MACOS_DIR/VaultNet" ./cmd/vaultnet-app

echo "[4/5] Packaging VaultNet.app bundle with AppIcon.icns..."
cp "$ROOT/vaultnet" "$MACOS_DIR/vaultnet-cli"
cp "$ROOT/bin/vaultnet-helper" "$MACOS_DIR/vaultnet-helper"
chmod 755 "$MACOS_DIR/VaultNet" "$MACOS_DIR/vaultnet-cli" "$MACOS_DIR/vaultnet-helper"
cp "$ROOT/build/macos/Info.plist" "$CONTENTS/Info.plist"
cp "$ROOT/build/macos/AppIcon.icns" "$RES_DIR/AppIcon.icns"
printf "APPL????" > "$CONTENTS/PkgInfo"

echo "[5/5] Signing VaultNet.app (ad-hoc codesign)..."
/usr/bin/codesign --force --deep --sign - "$APP_DIR"
/usr/bin/codesign --verify --verbose=2 "$APP_DIR"

if [ "${SKIP_INSTALL:-0}" != "1" ]; then
  # Install into /Applications if writable by user, otherwise ~/Applications
  if [ -w "/Applications" ]; then
    rm -rf "/Applications/VaultNet.app"
    cp -R "$APP_DIR" "/Applications/VaultNet.app"
    echo "Installed native macOS app to: /Applications/VaultNet.app"
  else
    mkdir -p "$HOME/Applications"
    rm -rf "$HOME/Applications/VaultNet.app"
    cp -R "$APP_DIR" "$HOME/Applications/VaultNet.app"
    echo "Installed native macOS app to: $HOME/Applications/VaultNet.app"
  fi
fi

echo "Bundle ready: $APP_DIR"
