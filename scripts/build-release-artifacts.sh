#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="${VERSION:-$(git describe --tags --exact-match 2>/dev/null || echo "dev")}"
TARGETS="${TARGETS:-linux/amd64 linux/arm64 windows/amd64 windows/arm64}"

if [ "${SKIP_UI_BUILD:-0}" != "1" ]; then
  echo "[1/3] Building embedded Web UI..."
  (cd "$ROOT/web" && pnpm build)
fi

mkdir -p "$ROOT/dist"
STAGING_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/vaultnet-release.XXXXXX")"
trap 'rm -rf "$STAGING_ROOT"' EXIT

echo "[2/3] Cross-compiling VaultNet release archives (version=$VERSION)..."
for spec in $TARGETS; do
  GOOS="${spec%/*}"
  GOARCH="${spec#*/}"
  NAME="vaultnet-${VERSION}-${GOOS}-${GOARCH}"
  PKG_DIR="$STAGING_ROOT/$NAME"
  mkdir -p "$PKG_DIR"

  BIN_NAME="vaultnet"
  if [ "$GOOS" = "windows" ]; then
    BIN_NAME="vaultnet.exe"
  fi

  echo "  -> building $GOOS/$GOARCH"
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
    go build -trimpath -ldflags="-s -w" -o "$PKG_DIR/$BIN_NAME" ./cmd/vaultnet

  cp "$ROOT/LICENSE" "$ROOT/README.md" "$PKG_DIR/"

  if [ "$GOOS" = "windows" ]; then
    cat > "$PKG_DIR/Start-VaultNet.bat" <<'EOF'
@echo off
start "" "%~dp0vaultnet.exe" serve --open
EOF
    OUT="$ROOT/dist/${NAME}.zip"
    rm -f "$OUT"
    (cd "$STAGING_ROOT" && zip -q -r "$OUT" "$NAME")
    echo "     packed: $OUT"
  else
    OUT="$ROOT/dist/${NAME}.tar.gz"
    rm -f "$OUT"
    tar -C "$STAGING_ROOT" -czf "$OUT" "$NAME"
    echo "     packed: $OUT"
  fi
done

if [ "${BUILD_MACOS_DMG:-0}" = "1" ] && [ "$(uname -s)" = "Darwin" ]; then
  echo "[3/3] Packaging macOS DMG(s)..."
  for arch in ${MACOS_ARCHES:-$(go env GOARCH)}; do
    VERSION="$VERSION" TARGET_ARCH="$arch" SKIP_UI_BUILD=1 "$ROOT/scripts/package-macos-dmg.sh"
  done
else
  echo "[3/3] Done building cross-platform CLI + Web UI archives."
fi

(
  cd "$ROOT/dist"
  shopt -s nullglob
  files=(*.dmg *.tar.gz *.zip)
  if [ "${#files[@]}" -gt 0 ]; then
    if command -v shasum >/dev/null 2>&1; then
      shasum -a 256 "${files[@]}" > SHA256SUMS.txt
    elif command -v sha256sum >/dev/null 2>&1; then
      sha256sum "${files[@]}" > SHA256SUMS.txt
    fi
    echo "Checksums written to: $ROOT/dist/SHA256SUMS.txt"
    cat SHA256SUMS.txt
  fi
)
