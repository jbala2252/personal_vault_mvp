#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="${1:?Usage: embed_rust_macos.sh <App.app> }"
LIB="$ROOT/native/artifacts/macos/libvault_crypto_core.dylib"
[ -f "$LIB" ] || { echo 'Build macOS Rust artifact first.' >&2; exit 2; }
FRAMEWORKS="$APP/Contents/Frameworks"
mkdir -p "$FRAMEWORKS"
install -m 755 "$LIB" "$FRAMEWORKS/libvault_crypto_core.dylib"
if [ -n "${PVAULT_CODESIGN_IDENTITY:-}" ]; then
  codesign --force --sign "$PVAULT_CODESIGN_IDENTITY" --options runtime "$FRAMEWORKS/libvault_crypto_core.dylib"
  codesign --force --deep --sign "$PVAULT_CODESIGN_IDENTITY" --options runtime "$APP"
else
  codesign --force --sign - "$FRAMEWORKS/libvault_crypto_core.dylib"
  codesign --force --deep --sign - "$APP"
  echo 'Ad-hoc signed for local/debug use only; release distribution requires a valid Developer ID signature.' >&2
fi
