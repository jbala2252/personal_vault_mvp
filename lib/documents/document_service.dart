import 'dart:typed_data';

import 'document_models.dart';
import 'document_ports.dart';

/// Coordinates encrypted import, immutable version creation and retrieval.
/// No plaintext metadata is sent to persistence or object-store ports.
class DocumentService {
  DocumentService({
    required this.crypto,
    required this.objects,
    required this.repository,
    required this.ids,
    required this.currentKeyEpoch,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  final DocumentCryptography crypto;
  final EncryptedDocumentObjectStore objects;
  final EncryptedDocumentRepository repository;
  final OpaqueIdGenerator ids;
  final int Function() currentKeyEpoch;
  final DateTime Function() _clock;

  Future<String> importDocument(DocumentDraft draft) async {
    _validateDraft(draft);
    final now = _clock().toUtc();
    final documentId = ids.newId();
    final versionId = ids.newId();
    final objectId = ids.newId();
    final epoch = currentKeyEpoch();

    final encryptedObject = await crypto.encryptContent(
      objectId: objectId,
      keyEpoch: epoch,
      plaintext: draft.bytes,
    );
    if (encryptedObject.objectId != objectId ||
        encryptedObject.keyEpoch != epoch) {
      throw StateError('Crypto provider returned mismatched object binding.');
    }

    final encryptedMetadata = await crypto.encryptMetadata(
      documentId: documentId,
      keyEpoch: epoch,
      metadata: _metadata(draft),
    );
    final encryptedVersionMetadata = await crypto.encryptVersionMetadata(
      documentId: documentId,
      versionId: versionId,
      keyEpoch: epoch,
      metadata: {'createdAtUtc': now.toIso8601String()},
    );

    final manifest = EncryptedDocumentManifest(
      documentId: documentId,
      keyEpoch: epoch,
      encryptedMetadata: encryptedMetadata,
      versions: [
        EncryptedDocumentVersion(
          versionId: versionId,
          objectId: objectId,
          keyEpoch: epoch,
          encryptedVersionMetadata: encryptedVersionMetadata,
          createdAtUtc: now,
        ),
      ],
      currentVersionId: versionId,
      createdAtUtc: now,
      updatedAtUtc: now,
    );

    // Object first, manifest second. An orphan ciphertext object is safe and
    // can be garbage-collected; a manifest pointing to a missing object is not.
    await objects.put(encryptedObject);
    try {
      await repository.insert(manifest);
    } catch (_) {
      await objects.delete(objectId);
      rethrow;
    }
    return documentId;
  }

  Future<String> appendVersion({
    required String documentId,
    required Uint8List plaintext,
  }) async {
    if (plaintext.isEmpty) throw ArgumentError('Document content is empty.');
    final existing = await repository.get(documentId);
    if (existing == null || existing.deletedAtUtc != null) {
      throw StateError('Document does not exist or is deleted.');
    }
    final now = _clock().toUtc();
    final versionId = ids.newId();
    final objectId = ids.newId();
    final epoch = currentKeyEpoch();
    final encryptedObject = await crypto.encryptContent(
      objectId: objectId,
      keyEpoch: epoch,
      plaintext: plaintext,
    );
    if (encryptedObject.objectId != objectId ||
        encryptedObject.keyEpoch != epoch) {
      throw StateError('Crypto provider returned mismatched object binding.');
    }
    final encryptedVersionMetadata = await crypto.encryptVersionMetadata(
      documentId: documentId,
      versionId: versionId,
      keyEpoch: epoch,
      metadata: {'createdAtUtc': now.toIso8601String()},
    );
    final updated = EncryptedDocumentManifest(
      documentId: existing.documentId,
      keyEpoch: epoch,
      encryptedMetadata: existing.encryptedMetadata,
      versions: [
        ...existing.versions,
        EncryptedDocumentVersion(
          versionId: versionId,
          objectId: objectId,
          keyEpoch: epoch,
          encryptedVersionMetadata: encryptedVersionMetadata,
          createdAtUtc: now,
        ),
      ],
      currentVersionId: versionId,
      createdAtUtc: existing.createdAtUtc,
      updatedAtUtc: now,
    );
    await objects.put(encryptedObject);
    try {
      await repository.appendVersion(updated);
    } catch (_) {
      await objects.delete(objectId);
      rethrow;
    }
    return versionId;
  }

  Future<Uint8List> readVersion({
    required String documentId,
    required String versionId,
  }) async {
    final manifest = await repository.get(documentId);
    if (manifest == null || manifest.deletedAtUtc != null) {
      throw StateError('Document does not exist or is deleted.');
    }
    EncryptedDocumentVersion? version;
    for (final candidate in manifest.versions) {
      if (candidate.versionId == versionId) {
        version = candidate;
        break;
      }
    }
    if (version == null) throw StateError('Document version not found.');
    final object = await objects.get(version.objectId);
    if (object == null) {
      throw StateError('Encrypted document object is missing.');
    }
    if (object.keyEpoch != version.keyEpoch ||
        object.objectId != version.objectId) {
      throw StateError('Encrypted object binding mismatch.');
    }
    return crypto.decryptContent(object: object);
  }

  Future<void> selectCurrentVersion({
    required String documentId,
    required String versionId,
  }) async {
    final manifest = await repository.get(documentId);
    if (manifest == null ||
        manifest.deletedAtUtc != null ||
        !manifest.versions.any((v) => v.versionId == versionId)) {
      throw StateError('Cannot select an unknown document version.');
    }
    await repository.selectCurrentVersion(
      documentId: documentId,
      versionId: versionId,
      updatedAtUtc: _clock().toUtc(),
    );
  }

  Future<void> deleteDocument(String documentId) =>
      repository.markDeleted(documentId: documentId, atUtc: _clock().toUtc());

  static Map<String, Object?> _metadata(DocumentDraft draft) => {
    'title': draft.title,
    'fileName': draft.fileName,
    'mimeType': draft.mimeType,
    'folderId': draft.folderId,
    'tags': draft.tags,
    'createdAtUtc': (draft.createdAtUtc ?? DateTime.now())
        .toUtc()
        .toIso8601String(),
  };

  static void _validateDraft(DocumentDraft draft) {
    if (draft.bytes.isEmpty) throw ArgumentError('Document content is empty.');
    if (draft.title.trim().isEmpty ||
        draft.fileName.trim().isEmpty ||
        draft.mimeType.trim().isEmpty) {
      throw ArgumentError(
        'Document title, filename and MIME type are required.',
      );
    }
    if (draft.bytes.length > 100 * 1024 * 1024) {
      throw ArgumentError('Document exceeds the 100 MiB import limit.');
    }
  }
}
