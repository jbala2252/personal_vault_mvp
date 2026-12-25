# Phase 4 — Encrypted synchronization foundation

## Delivered source components

- Provider-neutral `CloudStorageProvider` contract with capability reporting,
  opaque object names, conditional-write hook, change-feed cursor and retry
  failure classification.
- Immutable per-device journal publishing in `SyncEngine`.
- Device sequence and Hybrid Logical Clock model.
- Authenticated operation codec boundary: the codec must encrypt/authenticate
  the complete operation body. Only opaque operation ID, device partition and
  sequence may be exposed in an outer transport header.
- Bounded remote-object reads and continuation-cursor validation.
- Idempotency hooks and conflict preservation. Concurrent edits and tombstone
  conflicts are recorded rather than silently overwritten.
- Checkpoint cursor advances only after all returned change pages are processed.

## Security invariants

1. Provider adapters receive ciphertext streams and opaque names only.
2. Provider metadata must not contain filenames, titles, credentials, item types
   or plaintext tags.
3. The `SyncOperationCodec` is a security boundary. Production code must use the
   Rust crypto core and authenticate device identity, schema, vault identity,
   sequence, key epoch and operation body before returning an operation.
4. Each device writes only to its own journal partition.
5. HLC is an ordering aid, not a replacement for causal metadata or conflict
   detection.
6. A conflict is preserved for user resolution; no last-write-wins behavior.
7. A provider change feed is a hint. Periodic full reconciliation is required.

## Not yet delivered / not production-ready

- Google Drive, OneDrive and Dropbox OAuth/API adapters.
- SQLCipher-backed journal, cursor and checkpoint persistence.
- Concrete Rust-backed authenticated operation codec and device signatures.
- Full listing reconciliation, snapshot/checkpoint compaction, version vectors,
  tombstone retention policy and rollback-resistant signed checkpoint pointers.
- Resumable uploads, cancellation, rate-limit backoff and provider-specific
  conditional-write implementations.
- Cross-device integration tests and platform builds.

Do not enable cloud sync in a release until these gates and the Phase 1/2
cryptographic and persistence gates have passed. No live provider credentials
or real user data are used by the tests.
