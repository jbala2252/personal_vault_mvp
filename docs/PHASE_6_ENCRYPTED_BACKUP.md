# Phase 6 — Encrypted backup and restore source milestone

## Scope

This milestone adds an encrypted portable-backup envelope around a snapshot
provided by the persistence layer. The snapshot input must already contain
ciphertext-only records; this service does not export a live database itself.

## Format v1

- Opaque vault identifier, format version and KDF profile identifier.
- Argon2id-derived KEK (the Rust core's pinned profile: 64 MiB, 3 iterations,
  2 lanes) from a user-held recovery passphrase and random 16-byte salt.
- Fresh random 256-bit DEK for the backup payload.
- AES-256-GCM encryption of the snapshot with a fresh 96-bit nonce.
- AES-256-GCM key wrapping of the DEK with a separate fresh nonce.
- Authenticated associated data binds both payload and wrapped DEK to the
  format version and vault identifier.
- JSON/base64 transport envelope; the payload and DEK remain encrypted.

The backup is limited to 64 MiB minus the GCM tag because the current Rust ABI
caps an input ciphertext at 64 MiB. This is an in-memory implementation, not a
streaming large-file backup format.

## Security boundaries and limitations

- Callers must supply a consistent encrypted snapshot and write the returned
  backup bytes to a user-selected destination.
- No plaintext temporary file is created by this service.
- Dart/VM byte arrays cannot be guaranteed to be zeroized; best-effort buffer
  clearing is not proof of erasure.
- The backup passphrase must be high entropy and stored separately from the
  backup. A weak passphrase remains vulnerable to offline guessing.
- Format v1 is not yet a substitute for a complete recovery-kit protocol,
  device enrollment, signed manifests or anti-rollback state.
- Do not claim backup compatibility across future KDF parameter changes
  unless the profile identifier is preserved and migration is tested.
- Tests use a deliberately insecure fake crypto provider for orchestration
  tests only. They do not validate the Rust implementation or cryptography.

## Validation status

Source and tests added. Flutter analysis, Dart tests, Rust tests and native
runtime integration have not been run in this environment.
