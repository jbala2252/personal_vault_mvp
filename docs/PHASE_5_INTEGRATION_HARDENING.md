# Phase 5 — Integration and hardening baseline

## Delivered in this source milestone

- Added a ciphertext-only local document object store (`EncryptedFileObjectStore`).
  It uses opaque IDs, a versioned binary envelope, bounded reads, immutable object
  creation, temporary-file + rename writes, and rejects non-regular object paths.
- Added an explicit vault lock coordinator. It executes cleanup participants in
  order and does not report `locked` if any participant fails.
- Added a capability/readiness report so source interfaces cannot be confused
  with validated production implementations.
- Added synthetic tests for object round-trip, immutability, identifier
  validation, deletion, lock ordering and cleanup failure.

## Deliberate limitations

- The filesystem adapter stores ciphertext only, but filesystem deletion is not
  secure erasure. SSD wear levelling, snapshots and backups may retain old bytes.
- The adapter does not provide SQLCipher metadata transactions, FTS5, database
  key management, crash-recovery journaling or cross-process locking.
- Atomic rename semantics and directory permissions still require platform
  validation on Android, Windows and macOS.
- The lock coordinator is infrastructure; the application must register real
  participants for search caches, database handles, native key buffers, OCR
  buffers, thumbnails and temporary files.
- The Rust FFI, SQLCipher, platform keystores, recovery protocol and cloud
  adapters remain unvalidated/incomplete. No production security claim is made.

## Acceptance gates still open

1. Select and package a maintained SQLCipher distribution with FTS5 on all
   target platforms; implement transactional repositories.
2. Complete Rust/Dart FFI loading, error mapping, buffer ownership and tests.
3. Integrate Android Keystore, Windows CNG/DPAPI and macOS Keychain with
   device-bound key envelopes.
4. Register and test every lock participant, including failure and timeout
   behavior; ensure the UI cannot display an unlocked state after failure.
5. Run Flutter analysis/tests and Rust tests in CI on all target platforms.
6. Run clean-device recovery, interrupted-write, corruption and multi-device
   sync tests before enabling those features.

## Security note

This phase adds a local ciphertext object-store adapter and lifecycle controls;
it does not complete the production vault. Treat all readiness capabilities
below `validated` as release blockers.
