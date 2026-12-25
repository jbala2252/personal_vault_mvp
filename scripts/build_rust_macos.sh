#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust"
OUT="$ROOT/native/artifacts/macos"
mkdir -p "$OUT"
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release -p vault_crypto_core --target aarch64-apple-darwin
cargo build --release -p vault_crypto_core --target x86_64-apple-darwin
lipo -create \
  target/aarch64-apple-darwin/release/libvault_crypto_core.dylib \
  target/x86_64-apple-darwin/release/libvault_crypto_core.dylib \
  -output "$OUT/libvault_crypto_core.dylib"
