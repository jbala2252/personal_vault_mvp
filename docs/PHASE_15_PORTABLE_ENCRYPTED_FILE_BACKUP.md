# Phase 15 — Portable encrypted file backup

## Product decision

Personal Digital Vault uses manual, user-controlled encrypted file export/import. It does not require Google OAuth, a cloud account, a backend, or a provider-specific SDK. Users may transfer the exported file using any storage or transport they choose.

## Current implementation carried forward

- The active Windows/Android app exposes Export encrypted backup file and Import encrypted backup file actions.
- Export takes an encrypted SQLCipher database snapshot and wraps it with an independent passphrase-derived key using the Rust crypto provider (Argon2id + AEAD).
- Import reads a `.pvbackup` file and verifies/decrypts it before attempting SQLCipher snapshot restoration.
- The Windows Rust build scripts and short-path troubleshooting guidance are retained.

## Known gaps — do not treat as production complete

1. The current backup format is bound to the existing vault ID. Import requires the matching local vault envelope and cannot bootstrap a fresh installation on a new device.
2. The active application backup path currently snapshots the SQLCipher database. The document object store is not yet wired into the active application composition root, so attached document files are not yet guaranteed to be included.
3. Restore currently replaces the active database after closing persistence. A whole-vault staged directory swap with rollback is still required before production use.
4. Device-bound unlock credentials must never be exported. A portable backup must carry only the encrypted vault envelope and ciphertext payload, allowing the user to unlock with the master password or recovery key on the destination device and re-enrol device unlock there.
5. Backup size limits and the JSON/base64 representation need alignment and streaming/container hardening before large document backups.

## Required next implementation steps

- Version the `.pvbackup` container and include the encrypted vault envelope, vault ID, encrypted database snapshot, encrypted document objects, manifest, sizes and integrity metadata.
- Keep the vault envelope encrypted as produced by the vault's existing master-password/recovery-key wrapping. Do not include device unlock keys or OS secure-storage material.
- Support import before a local vault exists: validate/decrypt the outer backup, stage the envelope and encrypted database, verify SQLCipher with the vault key obtained after master-password/recovery-key unlock, then atomically activate the complete vault directory.
- For an existing vault, require explicit confirmation and preserve a rollback copy before activation.
- Include and verify every encrypted document object and its database manifest.
- Add tests for wrong backup passphrase, tampering, truncated files, unsupported versions, fresh-device restore, existing-vault rollback, missing document objects and interrupted activation.

## Validation status

Flutter/Dart SDK is not available in the implementation environment. No Flutter analyze, tests, or platform build are claimed for this phase. The source archive can be inspected and its ZIP integrity checked; Windows build success was previously reported by the user for the retained build scripts.
