# Phase 7 — SQLCipher persistence foundation

## Implemented in source

- Added `sqlite3` 3.x with the package build hook configured for its SQLCipher 4 native variant (`source: sqlcipher4`). The package advertises Android, Windows and macOS support; this project still requires actual release builds on each target before production approval.
- `SqlCipherVaultDatabase` opens with a raw 32-byte random database key, checks `PRAGMA cipher_version`, probes FTS5 by creating a temporary FTS5 table, applies schema migrations, and refuses to continue if the SQLCipher runtime is absent.
- Schema version 1 includes encrypted-record current state and immutable revisions; document manifests and immutable versions; an FTS5 index; recovery-kit records; append-only sync operations; sync conflicts; provider checkpoint and object mapping.
- Added encrypted-record, document-manifest, FTS5, sync and recovery repository adapters.
- Search uses FTS5 inside the SQLCipher database. Search terms are tokenized and quoted before MATCH; raw FTS operators from user input are not executed. Indexed title, filename, tags and OCR text are stored only in the encrypted database.
- Added `VaultDatabaseBackup`, connecting Phase 6 passphrase envelope backup/restore to a consistent SQLCipher `VACUUM INTO` snapshot and a validated encrypted database replacement. Snapshot bytes are zeroed best-effort after use.
- Lock closes the connection, checkpoints WAL, disposes the native database handle, clears the retained Dart key copy and removes stale WAL/SHM sidecars.

## Deliberate boundaries / gaps

- No real data migration from the original JSON-file prototype is implemented. Do not point this adapter at an existing database or import production data until a migration plan is tested.
- The backup envelope still inherits Phase 6's 64 MiB snapshot input ceiling. Larger databases need a separately designed chunked authenticated backup format; do not raise the limit without changing the Rust ABI and tests.
- The document binary object store remains a separate ciphertext-only filesystem store. This database stores only opaque object IDs and encrypted metadata.
- `package:sqlite3` calls are synchronous and currently run on the caller's isolate. Large queries, FTS scans, migrations and `VACUUM INTO` can block Flutter UI frames; move the connection and repository calls behind a dedicated database isolate (or validated async wrapper) before shipping.
- Sync `applyOperation` is disabled unless a synchronous domain materializer is injected. The materializer must apply the authenticated operation on the same SQLCipher connection/transaction; this prevents the repository from falsely marking unapplied remote data as complete. Do not enable cloud sync without that materializer and convergence tests.
- Recovery records persist status metadata and an optional encrypted envelope; recovery secret/phrase material is never stored.
- SQLCipher community build licensing, native binary provenance, FIPS requirements (if any), OS key storage, and release packaging must be reviewed before distribution. The `sqlite3` build hook downloads precompiled native assets; pin and verify their versions/SBOMs in the release pipeline.
- The database key must be a random 32-byte key from the vault key hierarchy. It must not be the master password or recovery passphrase.
- SQLCipher page encryption protects database files and their WAL contents at rest. It does not protect data from a compromised unlocked process or guarantee erasure from SSD snapshots, backups, swap, crash dumps or OS-managed memory.

## Validation status

The container used to produce this source archive has no Flutter, Dart or Rust toolchain. Therefore `flutter pub get`, `dart analyze`, Flutter tests, native compilation, SQLCipher runtime probes and Android/Windows/macOS builds were **not run**. ZIP integrity and source-level consistency checks only are available. This phase is an implementation candidate, not a validated production database.

## Required Phase 7 acceptance tests on a developer workstation

1. Confirm `PRAGMA cipher_version` returns a non-empty version and FTS5 virtual table creation succeeds on Android, Windows and macOS release builds.
2. Create a vault, close the app, inspect the database header and confirm it is not the plaintext SQLite header `SQLite format 3`.
3. Wrong key must fail to read schema/data; a corrupted page must fail integrity validation.
4. Insert/read/update/tombstone encrypted records; confirm immutable revision history.
5. Import a document, append/select versions, restart and verify metadata/version history.
6. Index title, filename, tags and local OCR text; search offline; confirm no search data appears in logs or network traffic.
7. Lock while active: ensure all repositories fail after close, WAL/SHM are handled, and reopening requires key material.
8. Create a Phase 6 backup, restore to a clean location with the correct recovery passphrase and database key, then verify records, documents, FTS index, recovery metadata and sync journal.
9. Wrong passphrase, wrong vault ID, wrong database key, truncated backup, tampered backup and interrupted restore must all fail without replacing the last valid database.
10. Exercise backup at the 64 MiB boundary and reject larger snapshots cleanly.
11. Measure database/FTS/backup latency and move all synchronous SQLite work off the UI isolate before production.
