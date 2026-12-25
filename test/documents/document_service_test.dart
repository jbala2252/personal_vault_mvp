import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/documents/document_models.dart';
import 'package:personal_vault/documents/document_ports.dart';
import 'package:personal_vault/documents/document_service.dart';

class _Ids implements OpaqueIdGenerator {
  int n = 0;
  @override
  String newId() => 'opaque-${++n}';
}

class _Crypto implements DocumentCryptography {
  @override
  Future<EncryptedDocumentObject> encryptContent({
    required String objectId,
    required int keyEpoch,
    required Uint8List plaintext,
  }) async => EncryptedDocumentObject(
    objectId: objectId,
    keyEpoch: keyEpoch,
    ciphertext: Uint8List.fromList(plaintext.map((b) => b ^ 0x5a).toList()),
    nonce: Uint8List(12),
    authTag: Uint8List(16),
  );

  @override
  Future<Uint8List> decryptContent({
    required EncryptedDocumentObject object,
  }) async =>
      Uint8List.fromList(object.ciphertext.map((b) => b ^ 0x5a).toList());

  @override
  Future<Uint8List> encryptMetadata({
    required String documentId,
    required int keyEpoch,
    required Map<String, Object?> metadata,
  }) async => Uint8List.fromList([1, 2, 3]);

  @override
  Future<Uint8List> encryptVersionMetadata({
    required String documentId,
    required String versionId,
    required int keyEpoch,
    required Map<String, Object?> metadata,
  }) async => Uint8List.fromList([4, 5, 6]);
}

class _Objects implements EncryptedDocumentObjectStore {
  final Map<String, EncryptedDocumentObject> values = {};
  @override
  Future<void> put(EncryptedDocumentObject object) async =>
      values[object.objectId] = object;
  @override
  Future<EncryptedDocumentObject?> get(String objectId) async =>
      values[objectId];
  @override
  Future<void> delete(String objectId) async => values.remove(objectId);
}

class _Repository implements EncryptedDocumentRepository {
  final Map<String, EncryptedDocumentManifest> values = {};
  @override
  Future<void> insert(EncryptedDocumentManifest manifest) async =>
      values[manifest.documentId] = manifest;
  @override
  Future<EncryptedDocumentManifest?> get(String documentId) async =>
      values[documentId];
  @override
  Future<void> appendVersion(EncryptedDocumentManifest manifest) async =>
      values[manifest.documentId] = manifest;
  @override
  Future<void> selectCurrentVersion({
    required String documentId,
    required String versionId,
    required DateTime updatedAtUtc,
  }) async {
    final old = values[documentId]!;
    values[documentId] = EncryptedDocumentManifest(
      documentId: old.documentId,
      keyEpoch: old.keyEpoch,
      encryptedMetadata: old.encryptedMetadata,
      versions: old.versions,
      currentVersionId: versionId,
      createdAtUtc: old.createdAtUtc,
      updatedAtUtc: updatedAtUtc,
    );
  }

  @override
  Future<void> markDeleted({
    required String documentId,
    required DateTime atUtc,
  }) async {
    final old = values[documentId]!;
    values[documentId] = EncryptedDocumentManifest(
      documentId: old.documentId,
      keyEpoch: old.keyEpoch,
      encryptedMetadata: old.encryptedMetadata,
      versions: old.versions,
      currentVersionId: old.currentVersionId,
      createdAtUtc: old.createdAtUtc,
      updatedAtUtc: atUtc,
      deletedAtUtc: atUtc,
    );
  }
}

void main() {
  late _Objects objects;
  late _Repository repository;
  late DocumentService service;
  setUp(() {
    objects = _Objects();
    repository = _Repository();
    service = DocumentService(
      crypto: _Crypto(),
      objects: objects,
      repository: repository,
      ids: _Ids(),
      currentKeyEpoch: () => 1,
      clock: () => DateTime.utc(2026, 1, 1),
    );
  });

  test('imports encrypted object and encrypted manifest', () async {
    final id = await service.importDocument(
      DocumentDraft(
        title: 'Synthetic',
        fileName: 'fixture.txt',
        mimeType: 'text/plain',
        bytes: Uint8List.fromList([1, 2, 3]),
      ),
    );
    expect(repository.values.containsKey(id), isTrue);
    expect(objects.values.length, 1);
    expect(repository.values[id]!.encryptedMetadata, isNotEmpty);
  });

  test('appends immutable version and can read either version', () async {
    final id = await service.importDocument(
      DocumentDraft(
        title: 'Synthetic',
        fileName: 'fixture.txt',
        mimeType: 'text/plain',
        bytes: Uint8List.fromList([1, 2, 3]),
      ),
    );
    final first = repository.values[id]!.versions.single.versionId;
    final second = await service.appendVersion(
      documentId: id,
      plaintext: Uint8List.fromList([9, 8]),
    );
    expect(repository.values[id]!.versions, hasLength(2));
    expect(repository.values[id]!.currentVersionId, second);
    expect(await service.readVersion(documentId: id, versionId: first), [
      1,
      2,
      3,
    ]);
    expect(await service.readVersion(documentId: id, versionId: second), [
      9,
      8,
    ]);
  });

  test('rejects empty document', () async {
    expect(
      () => service.importDocument(
        DocumentDraft(
          title: 'x',
          fileName: 'x',
          mimeType: 'text/plain',
          bytes: Uint8List(0),
        ),
      ),
      throwsArgumentError,
    );
  });
}
