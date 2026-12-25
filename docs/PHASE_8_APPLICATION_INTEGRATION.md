# Phase 8 — application persistence integration

## What changed

- The Flutter entry UI now treats SQLCipher as the source of truth for entries. Entry create, edit, list and delete operations no longer rewrite entry data into the legacy JSON payload.
- The remaining `personal-vault.pvault` JSON file is an encrypted unlock/recovery envelope only. It is not the entry database and must not be mistaken for a complete backup.
- A one-time, resumable migration imports legacy JSON entries into SQLCipher. Each entry is skipped if its ID is already committed, so an interrupted migration can resume without duplicating previously migrated records. The legacy payload is cleared only after migration completes.
- SQLCipher operations run on a dedicated Dart isolate. Only command maps, encrypted records and results cross the isolate boundary; the SQLite connection remains owned by the worker.
- The database key is derived from the random vault root key using HKDF-SHA-256 and a domain-separated context. The master password is not used as the SQLCipher key.
- Device unlock continues to store the random vault root key in `flutter_secure_storage`, protected by the platform's configured local-authentication flow. This is a device-local convenience mechanism, not cloud recovery.
- Entry records use a random per-record DEK. The DEK is wrapped by a category key derived with HKDF; payload encryption and key wrapping use Rust AES-256-GCM through `CryptoProvider` ABI v2. The wrapped-DEK nonce and wrapped key are framed into the existing ciphertext BLOB, while the payload nonce and tag remain in their existing columns.
- Lock closes the database worker, checkpoints and closes SQLCipher, clears the worker's retained key buffers best-effort, terminates the worker isolate, clears the UI entry cache and clears the vault session.
- Added unit tests for database-key derivation stability, domain separation by root key, output length and invalid input rejection.

## Explicit constraints

- This is source-level integration. Flutter, Dart and Rust toolchains were unavailable during generation; no analyzer, unit tests, native builds or runtime validation were performed.
- The application now requires the Rust crypto shared library (`libvault_crypto_core.so`, `vault_crypto_core.dll` or `libvault_crypto_core.dylib`) to be built and packaged for the target. If it is absent or ABI v2 is unavailable, entry persistence fails closed. Native build and packaging are not included in this phase.
- The `sqlite3` SQLCipher 4 native asset must also be correctly built and packaged. Runtime `cipher_version` and FTS5 probes remain mandatory.
- `flutter_secure_storage` and `local_auth` behavior must be verified separately on Android, Windows and macOS. Do not assume identical biometric, TPM, Keychain or DPAPI guarantees from the shared Dart API.
- The unlocked UI still materializes entry plaintext in Dart memory. Best-effort buffer overwrites cannot guarantee erasure of Dart strings, garbage-collected objects, widget state, screenshots, swap or crash dumps.
- Existing search filtering still runs against the unlocked in-memory entry list. The SQLCipher FTS5 index is not yet wired into the entry UI.
- Document metadata/version, recovery, sync and cloud repositories remain persistence foundations; the current UI only uses the encrypted-entry repository path.
- Phase 6/7 full database backup and restore are not connected to the UI. The old JSON-envelope-only export/import path has been disabled to avoid producing an incomplete backup that omits SQLCipher entries. Do not treat the envelope file as a backup.
- The per-record ciphertext framing is explicitly marked as encrypted-record schema version 2 and authenticated with version-2 AAD. Phase 7 schema-version-1 records are not silently interpreted as version 2; a database containing such records fails closed until an explicit data migration is implemented and tested.

## Acceptance tests required

1. Build and package the Rust ABI v2 shared library for Android, Windows and macOS; verify `isNativeCoreAvailable` and every crypto operation.
2. Build SQLCipher 4 with FTS5 for each target and verify `PRAGMA cipher_version`, FTS5 virtual-table creation and wrong-key rejection.
3. Create a vault, add/edit/delete entries, terminate the process, reopen and verify persistence.
4. Verify database file and WAL do not expose entry titles, usernames, secrets, notes or OCR text.
5. Verify random DEKs differ per record; tamper with payload ciphertext, tag, wrapped DEK, wrapping nonce, category, ID and key epoch and require authentication failure.
6. Simulate interruption after each legacy entry migration commit; restart and verify all entries migrate exactly once before the legacy payload is cleared.
7. Verify lock closes the SQLCipher connection and terminates the worker. Confirm no worker requests succeed after lock.
8. Test password unlock, recovery unlock and device unlock against the same database key on each platform.
9. Validate backup/restore of the SQLCipher database before re-enabling the UI backup actions.
10. Perform independent security review and clean-device recovery drills before storing real identity documents or credentials.
