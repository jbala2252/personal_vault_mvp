# Phase 17 — Portable backup app integration

## Implemented

- Active export now uses `PortableVaultBackupService` and includes the password/recovery wrapped vault envelope, SQLCipher snapshot, and all encrypted `.pvo` objects under the app-support `documents/objects` directory.
- Import is available from both first-launch (no local vault) and existing-vault screens.
- Import decrypts the outer file with its independent backup passphrase, authenticates the embedded envelope with the vault master password, stages the envelope/database/document objects, and opens the staged SQLCipher database through the normal persistence layer before offering activation.
- Restore activation targets the app's actual paths: `personal-vault.pvault`, `personal-vault.db`, and `documents/` under `getApplicationSupportDirectory()`.
- A durable transaction journal and rollback snapshot protect all three paths. Startup checks and recovers an interrupted transaction before checking whether a vault exists. If recovery cannot be proven safe, the app fails closed rather than offering vault creation.
- Existing device-bound unlock credentials are disabled after restore confirmation; they are not part of the portable file and must be enrolled again.
- Added transaction tests for successful activation and rollback on verification failure.

## Important scope boundary

The encrypted document object store is connected to the backup at the canonical app-support `documents/` path. The current main UI does not yet provide document import/view workflows, and the existing `DocumentService` has no app composition-root wiring in this codebase. Therefore this phase preserves and exports objects written through `EncryptedFileObjectStore` at that path, but it does not claim that a user-facing document feature is complete or that unrelated external document folders are included.

## Recovery behavior

The journal is written only after rollback copies are complete. Any journal found on startup is treated as an interrupted transaction and rolled back before vault startup. This is deliberately conservative: a crash after installation but before transaction commit may revert the imported vault on next launch. The journal and rollback data are app-private but are not tamper-proof against an attacker with filesystem write access.

## Validation status

Source-level integration and test cases were added. Flutter/Dart SDK is not installed in the implementation environment, so `flutter analyze`, `flutter test`, and platform builds were not run. Do not treat this phase as runtime-verified until those commands pass on the target Windows/Android/macOS toolchains.
