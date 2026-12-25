import 'dart:typed_data';

import 'sync_models.dart';

/// Backed by SQLCipher in the production implementation. Journal rows are
/// append-only; a provider cursor/checkpoint advances only after verification.
abstract interface class SyncRepository {
  Future<List<SyncOperation>> pendingOperations({int limit = 100});
  Future<void> markUploaded(String operationId, String providerObjectId);
  Future<bool> hasApplied(String operationId);
  Future<void> recordRemoteOperation(SyncOperation operation);
  Future<String?> currentRevision(String itemId);
  Future<void> applyOperation(SyncOperation operation);
  Future<void> recordConflict(SyncConflict conflict);
  Future<SyncCheckpoint?> loadCheckpoint();
  Future<void> saveCheckpoint(SyncCheckpoint checkpoint);
  Future<String?> providerObjectIdForOperation(String operationId);
}

abstract interface class SyncOperationCodec {
  /// Verify AEAD/signature and decode. Reject malformed, unauthenticated,
  /// unsupported schema and unauthorized device operations.
  Future<Uint8List> encodeAndAuthenticate(SyncOperation operation);
  Future<SyncOperation> decodeAndVerify(List<int> ciphertext);
}

abstract interface class SyncIdGenerator {
  String nextId();
}
