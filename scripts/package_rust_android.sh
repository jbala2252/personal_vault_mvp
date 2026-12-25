#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/native/artifacts/android"
DEST="$ROOT/android/app/src/main/jniLibs"
[ -d "$SRC" ] || { echo 'Build Android Rust artifacts first.' >&2; exit 2; }
mkdir -p "$DEST"
cp -R "$SRC"/* "$DEST"/
echo "Packaged Android Rust libraries in $DEST"
