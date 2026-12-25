#!/usr/bin/env bash
set -euo pipefail
LIB="${1:?Usage: verify_rust_exports.sh <shared-library> }"
for SYMBOL in pvault_abi_version pvault_random_bytes pvault_derive_kek pvault_generate_dek pvault_derive_category_key pvault_aes256gcm_encrypt pvault_aes256gcm_decrypt pvault_wrap_key pvault_unwrap_key pvault_zeroize; do
  if ! nm -D "$LIB" 2>/dev/null | grep -q " $SYMBOL$"; then
    echo "Missing exported ABI symbol: $SYMBOL" >&2
    exit 1
  fi
done
echo "Rust ABI exports verified: $LIB"
