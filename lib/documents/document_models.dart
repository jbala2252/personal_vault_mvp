import 'dart:typed_data';

/// Plaintext exists only in memory while the user is actively importing or
/// viewing a document. Never persist or serialize this model directly.
class DocumentDraft {
  const DocumentDraft({
    required this.title,
    required this.fileName,
    required this.mimeType,
    required this.bytes,
    this.folderId,
    this.tags = const [],
    this.createdAtUtc,
  });

  final String title;
  final String fileName;
  final String mimeType;
  final Uint8List bytes;
  final String? folderId;
  final List<String> tags;
  final DateTime? createdAtUtc;
}

/// Ciphertext-only document manifest. All descriptive metadata is encrypted
/// in [encryptedMetadata]; the outer identifiers are random opaque values.
class EncryptedDocumentManifest {
  const EncryptedDocumentManifest({
    required this.documentId,
    required this.keyEpoch,
    required this.encryptedMetadata,
    required this.versions,
    required this.currentVersionId,
    required this.createdAtUtc,
    required this.updatedAtUtc,
    this.deletedAtUtc,
  });

  final String documentId;
  final int keyEpoch;
  final Uint8List encryptedMetadata;
  final List<EncryptedDocumentVersion> versions;
  final String currentVersionId;
  final DateTime createdAtUtc;
  final DateTime updatedAtUtc;
  final DateTime? deletedAtUtc;
}

/// Each version is immutable. [objectId] is a random opaque object identifier;
/// [encryptedContentHash] is encrypted metadata, not a plaintext hash.
class EncryptedDocumentVersion {
  const EncryptedDocumentVersion({
    required this.versionId,
    required this.objectId,
    required this.keyEpoch,
    required this.encryptedVersionMetadata,
    required this.createdAtUtc,
  });

  final String versionId;
  final String objectId;
  final int keyEpoch;
  final Uint8List encryptedVersionMetadata;
  final DateTime createdAtUtc;
}

class EncryptedDocumentObject {
  const EncryptedDocumentObject({
    required this.objectId,
    required this.keyEpoch,
    required this.ciphertext,
    required this.nonce,
    required this.authTag,
  });

  final String objectId;
  final int keyEpoch;
  final Uint8List ciphertext;
  final Uint8List nonce;
  final Uint8List authTag;
}
