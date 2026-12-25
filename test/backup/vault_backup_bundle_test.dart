import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/backup/staged_vault_restore.dart';
import 'package:personal_vault/backup/vault_backup_bundle.dart';
import 'package:personal_vault/documents/document_models.dart';

void main() {
  test('bundle round-trips encrypted database and document objects', () {
    final bundle = VaultBackupBundle(
      vaultEnvelope: _testEnvelope(),
      encryptedDatabaseSnapshot: Uint8List.fromList([1, 2, 3, 4]),
      documentObjects: [
        EncryptedDocumentObject(
          objectId: 'document_object_012345',
          keyEpoch: 2,
          nonce: Uint8List(12)..[0] = 7,
          authTag: Uint8List(16)..[0] = 8,
          ciphertext: Uint8List.fromList([9, 10, 11]),
        ),
      ],
    );
    final decoded = VaultBackupBundle.decode(bundle.encode());
    expect(decoded.encryptedDatabaseSnapshot, [1, 2, 3, 4]);
    expect(decoded.documentObjects, hasLength(1));
    expect(decoded.documentObjects.single.objectId, 'document_object_012345');
    expect(decoded.documentObjects.single.ciphertext, [9, 10, 11]);
  });

  test('bundle rejects duplicate opaque document identifiers', () {
    EncryptedDocumentObject object(String id) => EncryptedDocumentObject(
      objectId: id,
      keyEpoch: 1,
      nonce: Uint8List(12),
      authTag: Uint8List(16),
      ciphertext: Uint8List.fromList([1]),
    );
    expect(
      () => VaultBackupBundle(
        encryptedDatabaseSnapshot: Uint8List.fromList([1]),
        documentObjects: [object('duplicate_object_1234'), object('duplicate_object_1234')],
      ),
      throwsFormatException,
    );
  });

  test('staged restore writes only into isolated directory and verifies DB', () async {
    final root = await Directory.systemTemp.createTemp('pdv-restore-test-');
    addTearDown(() async { if (await root.exists()) await root.delete(recursive: true); });
    final bundle = VaultBackupBundle(
      vaultEnvelope: _testEnvelope(),
      encryptedDatabaseSnapshot: Uint8List.fromList([4, 5, 6]),
      documentObjects: [
        EncryptedDocumentObject(
          objectId: 'document_object_012345', keyEpoch: 1,
          nonce: Uint8List(12), authTag: Uint8List(16),
          ciphertext: Uint8List.fromList([7, 8]),
        ),
      ],
    );
    var verified = false;
    final staged = await StagedVaultRestoreService(stagingParent: root).stage(
      decryptedBundleBytes: bundle.encode(),
      verifyDatabase: (file) async {
        expect(await file.readAsBytes(), [4, 5, 6]);
        verified = true;
      },
    );
    expect(verified, isTrue);
    expect(staged.documentCount, 1);
    expect(await File('${staged.documentDirectory.path}${Platform.pathSeparator}objects${Platform.pathSeparator}document_object_012345.pvo').exists(), isTrue);
    await staged.discard();
    expect(await staged.directory.exists(), isFalse);
  });

  test('failed staged validation removes staging and preserves parent', () async {
    final root = await Directory.systemTemp.createTemp('pdv-restore-fail-');
    addTearDown(() async { if (await root.exists()) await root.delete(recursive: true); });
    final bundle = VaultBackupBundle(
      vaultEnvelope: _testEnvelope(),
      encryptedDatabaseSnapshot: Uint8List.fromList([1]), documentObjects: const [],
    );
    await expectLater(
      StagedVaultRestoreService(stagingParent: root).stage(
        decryptedBundleBytes: bundle.encode(),
        verifyDatabase: (_) async => throw StateError('invalid SQLCipher snapshot'),
      ),
      throwsStateError,
    );
    expect(await root.list().isEmpty, isTrue);
  });
}

Map<String, dynamic> _testEnvelope() => {
  'version': 2, 'vaultId': 'vault_0123456789abcdef',
  'kdf': {'name':'Argon2id'}, 'keyWrap': {'nonce':'x'},
  'recoveryWrap': {'nonce':'x'}, 'payload': {'nonce':'x'},
};

