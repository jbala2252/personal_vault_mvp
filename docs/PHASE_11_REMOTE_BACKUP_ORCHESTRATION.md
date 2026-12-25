# Phase 11 — Remote encrypted-backup orchestration

## Implemented

- `RemoteBackupService` coordinates an existing encrypted SQLCipher snapshot with a `CloudStorageProvider`.
- Uploads only the passphrase-protected encrypted envelope; the cloud receives an opaque UUID filename and non-sensitive format marker.
- Lists all backup pages and sorts newest-first when provider timestamps exist.
- Downloads and authenticates a selected backup using the expected vault identity and recovery passphrase.
- Exposes deletion of an explicitly selected remote backup.
- Restore returns an authenticated encrypted database snapshot only. It does not overwrite the active database or choose a destination.

## Required restore procedure

1. Lock the vault and close/purge the active SQLCipher connection.
2. Download and authenticate the remote envelope.
3. Write the returned encrypted snapshot to a unique staging file on the same volume as the active database.
4. Open the staged database using the local database key and run SQLCipher integrity checks plus application schema validation.
5. Preserve a recoverable copy of the current database and its WAL/SHM state.
6. Require explicit user confirmation, then activate the staged database using an atomic same-volume rename/swap. Roll back to the preserved database on any failure.
7. Purge staging artifacts and in-memory buffers.

The orchestration service intentionally stops before step 3 because platform file locking, database lifecycle and atomic replacement belong to the vault persistence layer, not the cloud provider.

## Scope limits

- The current SQLCipher snapshot bridge backs up the encrypted database only. Encrypted document object-store files are not yet included; do not advertise this as a complete vault backup until document packaging is implemented.
- OAuth token acquisition remains a platform adapter responsibility. No client secret is embedded.
- No Flutter settings UI or automatic/background backup is added in this phase.
- The provider's maximum object limit and the envelope service's snapshot limit both apply.
- A wrong recovery passphrase, modified envelope, or vault-ID mismatch must fail before staging.

## Validation

Source-level implementation only in this environment. Flutter/Dart SDK is unavailable here, so formatter, analyzer, tests and native builds have not been run. Live Google Drive behavior and platform OAuth remain unverified.
