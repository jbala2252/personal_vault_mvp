# Phase 16 — Portable vault envelope, documents and staged restore

## Implemented in this phase

- Backup bundle format v2 can carry the password/recovery-key wrapped vault envelope alongside the encrypted SQLCipher snapshot and all encrypted document objects supplied by the caller.
- `PortableVaultBackupService` exports and imports portable bundles. Import no longer requires a pre-existing local vault ID; it validates the outer backup authentication, bundle format, embedded vault identity and portable envelope presence.
- Device-specific unlock material is not part of the export API and known device-key fields are rejected from the portable envelope.
- Staged restore writes the vault envelope, encrypted database and every encrypted document object into a staging tree. Document objects are written in the `documents/objects` layout expected by `EncryptedFileObjectStore`.
- `activateWithRollback` moves the existing vault root aside, installs the staged root, runs post-install verification and restores the previous root if verification fails.

## Required application integration still outstanding

The active `main.dart` flow still uses the legacy same-vault import/export path. It does not yet call `PortableVaultBackupService`, nor does the app composition root currently instantiate the encrypted document object store as the authoritative document persistence path. The staging/rollback API is implemented but is not yet wired to the app's actual database and vault-envelope locations.

Therefore this phase provides the portable backup/restore core, not a claim that the end-user UI can already restore onto a clean device. Do not treat the feature as production-ready until that integration is complete.

## Security properties and limits

- The inner vault envelope is still protected by the vault's master password and recovery key wrapping. The outer backup has a separate recovery passphrase.
- OS secure-storage credentials, biometric enrollment and device-bound unlock keys must be re-enrolled on a destination device and are not portable.
- The import caller must unlock the embedded envelope and use the resulting vault key to verify the staged SQLCipher database before activation.
- Activation must occur with the app closed to DB handles and with active/staging/rollback directories on the same filesystem.
- Directory rename provides atomic namespace replacement on supported local filesystems; power-loss recovery still requires startup inspection of `.rollback` and a restore transaction marker. That startup journal is not yet integrated.
- Bundle v2 currently uses JSON/base64 and has a 90 MiB aggregate payload cap. Streaming container format and larger-file support remain future hardening work.

## Validation

Flutter/Dart SDK is unavailable in the implementation environment. Source edits and ZIP integrity can be checked here, but `flutter analyze`, unit tests and platform builds have not been run.
