import '../domain/encrypted_record.dart';

/// Storage contract for the local encrypted vault.
///
/// The production implementation MUST be backed by SQLCipher SQLite with
/// FTS5, use OS-protected database key material, and close all statements,
/// cursors and connections on lock. No plaintext entity fields are accepted.
abstract interface class VaultDatabase {
  Future<void> open({required List<int> databaseKey});
  Future<void> insertRecord(EncryptedRecord record);
  Future<EncryptedRecord?> getRecord(String id);
  Future<List<EncryptedRecord>> listRecords({String? category});
  Future<void> appendRevision(EncryptedRecord record);
  Future<void> markDeleted(String id, DateTime deletedAtUtc);
  Future<void> checkpoint();
  Future<void> closeAndPurge();
}

/// Source adapter exists, but production readiness remains false until native
/// release builds, key storage, FTS5 and recovery tests pass on every target.
class SqlCipherReadiness {
  const SqlCipherReadiness._();
  static const String requiredEngine = 'SQLCipher 4-backed SQLite';
  static const String requiredSearch = 'FTS5';
  static const bool sourceAdapterImplemented = true;
  static const bool productionValidated = false;
}
