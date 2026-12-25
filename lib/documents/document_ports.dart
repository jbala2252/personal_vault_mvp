import 'dart:typed_data';

import 'document_models.dart';

/// Implement with the Rust crypto core. Implementations must use a fresh DEK
/// per document version and bind opaque IDs/version/key epoch as AEAD AAD.
abstract interface class DocumentCryptography {
  Future<EncryptedDocumentObject> encryptContent({
    required String objectId,
    required int keyEpoch,
    required Uint8List plaintext,
  });

  Future<Uint8List> decryptContent({required EncryptedDocumentObject object});

  Future<Uint8List> encryptMetadata({
    required String documentId,
    required int keyEpoch,
    required Map<String, Object?> metadata,
  });

  Future<Uint8List> encryptVersionMetadata({
    required String documentId,
    required String versionId,
    required int keyEpoch,
    required Map<String, Object?> metadata,
  });
}

/// Stores ciphertext only. A filesystem implementation must use opaque names,
/// restrictive permissions, atomic writes and safe temporary-file cleanup.
abstract interface class EncryptedDocumentObjectStore {
  Future<void> put(EncryptedDocumentObject object);
  Future<EncryptedDocumentObject?> get(String objectId);
  Future<void> delete(String objectId);
}

/// Stores only encrypted manifests. A SQLCipher-backed implementation is
/// required before this can be considered production persistence.
abstract interface class EncryptedDocumentRepository {
  Future<void> insert(EncryptedDocumentManifest manifest);
  Future<EncryptedDocumentManifest?> get(String documentId);
  Future<void> appendVersion(EncryptedDocumentManifest manifest);
  Future<void> selectCurrentVersion({
    required String documentId,
    required String versionId,
    required DateTime updatedAtUtc,
  });
  Future<void> markDeleted({
    required String documentId,
    required DateTime atUtc,
  });
}

abstract interface class OpaqueIdGenerator {
  String newId();
}
