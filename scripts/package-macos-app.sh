#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

APP_DIR="$ROOT/dist/VaultNet.app"
CONTENTS="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS/MacOS"
RES_DIR="$CONTENTS/Resources"

echo "[1/5] Building embedded Signal Graphite Web UI..."
(cd "$ROOT/web" && pnpm build)

echo "[2/5] Building Go CLI (vaultnet) & Privileged Helper (vaultnet-helper)..."
mkdir -p "$ROOT/bin"
go build -o "$ROOT/vaultnet" ./cmd/vaultnet
go build -o "$ROOT/bin/vaultnet-helper" ./cmd/vaultnet-helper

echo "[3/5] Compiling native macOS AppKit + WKWebView + Menu Bar executable..."
rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RES_DIR"
CGO_ENABLED=1 go build -o "$MACOS_DIR/VaultNet" ./cmd/vaultnet-app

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

echo "Bundle ready: $APP_DIR"
