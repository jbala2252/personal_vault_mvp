import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/backup/encrypted_backup.dart';
import 'package:personal_vault/backup/portable_vault_backup_service.dart';
import 'package:personal_vault/documents/document_models.dart';
import 'package:personal_vault/core/crypto_provider.dart';

// Legacy CryptoProvider test double. Portable backup cryptography is exercised
// through the real cryptography package and does not use this provider.
class FakeCrypto implements CryptoProvider {
  int _counter = 1;
  @override
  Future<int> get abiVersion async => 2;
  @override
  Future<bool> get isNativeCoreAvailable async => true;
  @override
  Future<Uint8List> randomBytes(int length) async =>
      Uint8List.fromList(List.generate(length, (_) => _counter++ & 0xff));
  @override
  Future<Uint8List> deriveKek({
    required Uint8List passwordUtf8,
    required Uint8List salt,
  }) async => Uint8List.fromList(
    List.generate(
      32,
      (i) => passwordUtf8[i % passwordUtf8.length] ^ salt[i % salt.length],
    ),
  );
  @override
  Future<Uint8List> generateDek() async => randomBytes(32);
  @override
  Future<Uint8List> deriveCategoryKey({
    required Uint8List vaultKey,
    required Uint8List context,
  }) async => Uint8List.fromList(
    List.generate(32, (i) => vaultKey[i] ^ context[i % context.length]),
  );
  @override
  Future<Uint8List> encryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List plaintext,
  }) async {
    final body = Uint8List.fromList(
      List.generate(
        plaintext.length,
        (i) => plaintext[i] ^ key[i % 32] ^ nonce[i % 12],
      ),
    );
    return Uint8List.fromList([...body, ..._tag(key, nonce, aad, body)]);
  }

  @override
  Future<Uint8List> decryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List ciphertextAndTag,
  }) async {
    if (ciphertextAndTag.length < 16) throw StateError('authentication failed');
    final body = Uint8List.fromList(
      ciphertextAndTag.sublist(0, ciphertextAndTag.length - 16),
    );
    if (!_equal(
      ciphertextAndTag.sublist(ciphertextAndTag.length - 16),
      _tag(key, nonce, aad, body),
    )) {
      throw StateError('authentication failed');
    }
    return Uint8List.fromList(
      List.generate(body.length, (i) => body[i] ^ key[i % 32] ^ nonce[i % 12]),
    );
  }

  @override
  Future<Uint8List> wrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List dek,
  }) async {
    final body = Uint8List.fromList(List.generate(32, (i) => dek[i] ^ kek[i]));
    return Uint8List.fromList([...body, ..._tag(kek, nonce, aad, body)]);
  }

  @override
  Future<Uint8List> unwrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List wrappedDek,
  }) async {
    final body = wrappedDek.sublist(0, 32);
    if (!_equal(wrappedDek.sublist(32), _tag(kek, nonce, aad, body))) {
      throw StateError('authentication failed');
    }
    return Uint8List.fromList(List.generate(32, (i) => body[i] ^ kek[i]));
  }

  Uint8List _tag(
    List<int> key,
    List<int> nonce,
    List<int> aad,
    List<int> body,
  ) {
    var sum = 0;
    for (final b in [...key, ...nonce, ...aad, ...body]) {
      sum = (sum + b) & 0xff;
    }
    return Uint8List(16)..fillRange(0, 16, sum);
  }

  bool _equal(List<int> a, List<int> b) =>
      a.length == b.length &&
      List.generate(a.length, (i) => a[i] == b[i]).every((v) => v);
}

void main() {
  const vaultId = 'vault_0123456789abcdef';
  const passphrase = 'synthetic-recovery-passphrase';
  test('backup round-trips encrypted snapshot', () async {
    final exporter = EncryptedBackupService(FakeCrypto());
    final importer = EncryptedBackupService(FakeCrypto());
    final snapshot = Uint8List.fromList(List.generate(1024, (i) => i & 0xff));
    final backup = await exporter.create(
      vaultId: vaultId,
      recoveryPassphrase: passphrase,
      encryptedSnapshot: snapshot,
    );
    final restored = await importer.restore(
      backupBytes: backup,
      expectedVaultId: vaultId,
      recoveryPassphrase: passphrase,
    );
    expect(restored, snapshot);
  });
  test('backup rejects a different vault identity', () async {
    final service = EncryptedBackupService(FakeCrypto());
    final backup = await service.create(
      vaultId: vaultId,
      recoveryPassphrase: passphrase,
      encryptedSnapshot: Uint8List.fromList([1, 2, 3]),
    );
    await expectLater(
      service.restore(
        backupBytes: backup,
        expectedVaultId: 'vault_fedcba9876543210',
        recoveryPassphrase: passphrase,
      ),
      throwsFormatException,
    );
  });

  test('portable backup imports on a fresh device without expected vault ID', () async {
    final service = PortableVaultBackupService(FakeCrypto());
    final envelope = <String, dynamic>{
      'version': 2,
      'vaultId': vaultId,
      'kdf': {'name': 'Argon2id'},
      'keyWrap': {'nonce': 'wrapped'},
      'recoveryWrap': {'nonce': 'wrapped'},
      'payload': {'nonce': 'wrapped'},
    };
    final doc = EncryptedDocumentObject(
      objectId: 'document_object_012345',
      keyEpoch: 1,
      nonce: Uint8List(12),
      authTag: Uint8List(16),
      ciphertext: Uint8List.fromList([7, 8, 9]),
    );
    final file = await service.exportBackup(
      vaultEnvelope: envelope,
      encryptedDatabaseSnapshot: Uint8List.fromList([1, 2, 3]),
      encryptedDocuments: [doc],
      backupPassphrase: passphrase,
    );
    final imported = await service.importBackup(
      backupFile: file,
      backupPassphrase: passphrase,
    );
    expect(imported.vaultEnvelope!['vaultId'], vaultId);
    expect(imported.encryptedDatabaseSnapshot, [1, 2, 3]);
    expect(imported.documentObjects, hasLength(1));
    expect(imported.documentObjects.single.ciphertext, [7, 8, 9]);
  });

  test('backup rejects an incorrect passphrase at DEK authentication', () async {
    final exporter = EncryptedBackupService(FakeCrypto());
    final importer = EncryptedBackupService(FakeCrypto());
    final backup = await exporter.create(
      vaultId: vaultId,
      recoveryPassphrase: passphrase,
      encryptedSnapshot: Uint8List.fromList([4, 5, 6, 7]),
    );
    await expectLater(
      importer.restore(
        backupBytes: backup,
        expectedVaultId: vaultId,
        recoveryPassphrase: 'different-recovery-passphrase',
      ),
      throwsFormatException,
    );
  });

  test('backup rejects tampering during authenticated decryption', () async {
    final service = EncryptedBackupService(FakeCrypto());
    final backup = await service.create(
      vaultId: vaultId,
      recoveryPassphrase: passphrase,
      encryptedSnapshot: Uint8List.fromList([1, 2, 3, 4]),
    );
    final envelope = jsonDecode(utf8.decode(backup)) as Map<String, dynamic>;
    final ciphertext = base64Decode(envelope['ciphertext'] as String);
    ciphertext[0] ^= 1;
    envelope['ciphertext'] = base64Encode(ciphertext);
    final changed = Uint8List.fromList(utf8.encode(jsonEncode(envelope)));
    await expectLater(
      service.restore(
        backupBytes: changed,
        expectedVaultId: vaultId,
        recoveryPassphrase: passphrase,
      ),
      throwsA(anything),
    );
  });
}
