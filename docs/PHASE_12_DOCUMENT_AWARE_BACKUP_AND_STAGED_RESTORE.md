# Phase 12 — Document-aware backup and staged restore

## Delivered

- `VaultBackupBundle` packages the encrypted SQLCipher snapshot and immutable encrypted document objects.
- Bundle format is versioned (`PDV-BUNDLE`, version 1), validates opaque object IDs, rejects duplicates, validates nonce/tag dimensions and enforces a 90 MiB total payload limit so the base64 JSON bundle fits inside the 128 MiB encrypted-envelope input limit.
- `EncryptedFileObjectStore.listAll()` enumerates ciphertext objects deterministically and fails closed on unexpected entries rather than silently omitting them.
- `VaultBackupCoordinator` checkpoints the SQLCipher database, exports an encrypted snapshot, collects encrypted document objects and delegates to the remote backup service. The app must hold its backup/read lock for a consistent point-in-time view.
- `RemoteBackupService.createVaultBackup` encrypts the complete bundle again with the independent recovery-passphrase envelope and uploads ciphertext only.
- `decryptVaultBackup` authenticates the outer envelope and decodes the bundle without touching the active vault.
- `StagedVaultRestoreService` writes the database snapshot and `.pvo` document objects into a fresh random staging directory, then invokes a caller-supplied SQLCipher verifier.
- A staged restore exposes an explicit activation callback. The app must implement that callback as an atomic swap of the complete vault root after user confirmation. Discard removes staging.

## Security boundaries

- No plaintext documents are backed up. Document objects must already be encrypted.
- The database verifier must open the staged SQLCipher snapshot with the vault's database key, require SQLCipher 4, run integrity checks, and close it before activation.
- Do not activate the database and document directory with separate file renames. Implement a single vault-root swap or a recoverable transaction journal at the application storage layer.
- Never overwrite an existing vault without explicit user confirmation and a verified rollback copy.
- Filesystem deletion is not guaranteed secure erasure on SSDs, snapshots, or backups.

## Limits

- Encrypted snapshot envelope input: 128 MiB.
- Bundle payload: 90 MiB total; up to 10,000 document objects.
- Individual document ciphertext: 100 MiB maximum.
- Remote download guard: 384 MiB for the encoded envelope.

## Remaining integration

The current UI still needs to call `VaultBackupCoordinator` from an explicit Backup action and connect restore staging to a tested whole-vault atomic activation implementation. Platform OAuth UI and end-to-end provider tests remain outstanding. The coordinator requires the application to serialize backup against document mutations to avoid a database/object-store snapshot mismatch.
