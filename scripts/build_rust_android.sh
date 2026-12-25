#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
command -v cargo-ndk >/dev/null || { echo 'Install cargo-ndk: cargo install cargo-ndk'; exit 2; }
OUT="$ROOT/native/artifacts/android"
mkdir -p "$OUT"
for ABI in arm64-v8a armeabi-v7a x86_64; do
  cargo ndk -t "$ABI" -o "$OUT" build --release -p vault_crypto_core
 done
