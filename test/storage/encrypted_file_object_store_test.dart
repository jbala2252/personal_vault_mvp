import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/storage/encrypted_file_object_store.dart';
import 'package:personal_vault/documents/document_models.dart';

void main() {
  late Directory temp;
  late EncryptedFileObjectStore store;
  const id = '0123456789abcdef0123456789abcdef';

  setUp(() async {
    temp = await Directory.systemTemp.createTemp('pvault-object-store-');
    store = EncryptedFileObjectStore(root: temp);
  });

  tearDown(() async {
    if (await temp.exists()) await temp.delete(recursive: true);
  });

  test('round trips ciphertext object without changing bytes', () async {
    final object = EncryptedDocumentObject(
      objectId: id,
      keyEpoch: 3,
      nonce: Uint8List.fromList(List.filled(12, 7)),
      authTag: Uint8List.fromList(List.filled(16, 8)),
      ciphertext: Uint8List.fromList([1, 2, 3, 4]),
    );
    await store.put(object);
    final loaded = await store.get(id);
    expect(loaded, isNotNull);
    expect(loaded!.keyEpoch, 3);
    expect(loaded.nonce, object.nonce);
    expect(loaded.authTag, object.authTag);
    expect(loaded.ciphertext, object.ciphertext);
  });

  test('objects are immutable and duplicate IDs are rejected', () async {
    final object = EncryptedDocumentObject(
      objectId: id,
      keyEpoch: 1,
      nonce: Uint8List(12),
      authTag: Uint8List(16),
      ciphertext: Uint8List.fromList([1]),
    );
    await store.put(object);
    await expectLater(store.put(object), throwsStateError);
  });

  test('rejects malformed opaque identifiers', () async {
    await expectLater(store.get('../private'), throwsArgumentError);
  });

  test('returns null for absent object and supports deletion', () async {
    expect(await store.get(id), isNull);
    final object = EncryptedDocumentObject(
      objectId: id,
      keyEpoch: 1,
      nonce: Uint8List(12),
      authTag: Uint8List(16),
      ciphertext: Uint8List.fromList([1]),
    );
    await store.put(object);
    await store.delete(id);
    expect(await store.get(id), isNull);
  });
}
