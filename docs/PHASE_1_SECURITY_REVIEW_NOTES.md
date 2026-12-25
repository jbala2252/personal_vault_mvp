# Phase 1 security review notes

## Trust boundaries

- Flutter widgets must not own long-lived master keys, vault keys or DEKs.
- The Rust core accepts byte buffers through a narrow C ABI. FFI does not guarantee that all copies can be erased; minimize copies and plaintext lifetime.
- The database stores encrypted payload bytes only. Plaintext search/OCR data must remain local and encrypted, and is not part of this milestone.
- Cloud providers are not involved in Phase 1.

## Primitive use

- Argon2id derives a key-encryption key from the master password and a random 16-byte salt.
- AES-256-GCM encrypts/authenticates data; callers must generate a unique 12-byte nonce per encryption under each key.
- Associated data should bind immutable envelope metadata (format version, object ID, category, schema version, key epoch and revision ID). Define one canonical byte encoding before connecting this ABI to persisted records.
- HKDF-SHA-256 derives domain-separated category keys. Context labels must be fixed, versioned protocol constants.
- OS CSPRNG supplies salts, vault keys, DEKs and nonces.

## Important limitations

- `zeroize` is best effort for owned Rust buffers. It cannot erase copies made by Dart, FFI marshalling, compiler/runtime, crash dumps, swap or OS facilities.
- C ABI callers must allocate correct output capacities and must not reuse an AES-GCM nonce with the same key.
- The ABI uses raw pointer/length pairs. All callers must obey the header contract; fuzz and boundary tests are required before production.
- The Rust crate is not independently audited. Dependency versions must be pinned in `Cargo.lock` after a successful dependency resolution and reviewed for advisories.
- No certification or production-readiness claim is made.
