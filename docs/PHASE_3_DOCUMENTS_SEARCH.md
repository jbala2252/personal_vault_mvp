# Phase 3 — Document management and encrypted search foundations

## Implemented in this source milestone

- Ciphertext-only document manifest and immutable version models.
- Document service orchestration for encrypted import, append-only versions,
  retrieval, current-version selection and tombstone deletion.
- Ports for Rust-backed document encryption, encrypted object storage and
  encrypted manifest persistence.
- Local-only search contract intended for FTS5 inside SQLCipher.
- On-device OCR contract. OCR output is plaintext and must be encrypted before
  persistence or indexing.
- Import size and metadata validation; opaque object identifiers; epoch binding.
- Object-first/manifest-second write order with compensating deletion on
  manifest failure.

## Deliberately not claimed as complete

- No production SQLCipher/FTS5 adapter is present. The existing readiness
  marker remains false.
- No filesystem encrypted-object adapter is selected or validated.
- The existing Rust FFI does not yet expose the complete document payload and
  metadata encryption contract consumed by `DocumentCryptography`.
- No platform OCR engine is wired.
- No UI workflow is connected to this service.
- No plaintext search index may be created outside the SQLCipher database.

## Required implementation gates

1. Implement `DocumentCryptography` against the Rust core with a fresh DEK per
   version and AEAD associated data binding document ID, version ID, object ID,
   category and key epoch.
2. Implement encrypted object storage with atomic writes, opaque filenames,
   restrictive permissions and temporary-file cleanup.
3. Implement encrypted manifest/revision tables and FTS5 within SQLCipher.
4. Ensure FTS rows are stored only inside SQLCipher and are purged on vault lock.
5. Wire an on-device OCR adapter; encrypt extracted text before indexing.
6. Add crash-consistency, tamper, large-file, deletion/tombstone and restore tests.
7. Validate Android, Windows and macOS packaging and lock-time cleanup.

## Security notes

- Do not store plaintext filename, title, MIME type, tags, folder names or OCR
  text in the outer manifest or cloud object names.
- Do not use a plaintext content hash as a cross-object identifier; it leaks
  equality. If integrity metadata is needed, keep it inside authenticated
  encrypted metadata or use a keyed construction reviewed for this purpose.
- Deletion is a tombstone operation; garbage collection must respect sync and
  backup retention rules.
- OCR output and search queries are sensitive plaintext while in use. Minimize
  lifetime and never send them to external services.
