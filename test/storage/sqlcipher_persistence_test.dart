import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/storage/sqlcipher_repositories.dart';
import 'package:personal_vault/storage/sqlcipher_vault_database.dart';
import 'package:personal_vault/storage/isolated_sqlcipher_vault_database.dart';
import 'package:personal_vault/domain/encrypted_record.dart';

void main() {
  late Directory temp;
  late SqlCipherVaultDatabase database;
  late File databaseFile;
  final key = Uint8List.fromList(List<int>.generate(32, (i) => i + 1));

  setUp(() async {
    temp = await Directory.systemTemp.createTemp('pvault-sqlcipher-test-');
    databaseFile = File('${temp.path}/vault.db');
    database = SqlCipherVaultDatabase(databaseFile: databaseFile);
    await database.open(databaseKey: key);
  });

  tearDown(() async {
    if (database.isOpen) await database.closeAndPurge();
    await temp.delete(recursive: true);
  });

  test('SQLCipher and FTS5 are required before the database opens', () async {
    expect(database.isOpen, isTrue);
    final bytes = await database.databaseFile.readAsBytes();
    expect(bytes.length, greaterThan(16));
    expect(String.fromCharCodes(bytes.take(15)), isNot('SQLite format 3'));
  });

  test(
    'FTS5 persists and returns opaque document/version identifiers',
    () async {
      final index = SqlCipherLocalSearchIndex(database);
      await index.indexDocument(
        documentId: 'doc_opaque_00000001',
        versionId: 'ver_opaque_00000001',
        title: 'Passport',
        fileName: 'travel-document.pdf',
        tags: ['identity', 'travel'],
        localOcrText: 'Synthetic test text only',
      );
      final results = await index.search('passport travel');
      expect(results, hasLength(1));
      expect(results.single.documentId, 'doc_opaque_00000001');
      expect(results.single.versionId, 'ver_opaque_00000001');
    },
  );

  test(
    'wrong database key is rejected for an existing encrypted database',
    () async {
      await database.checkpoint();
      await database.closeAndPurge();
      final wrongFile = File('${temp.path}/wrong.db');
      await databaseFile.copy(wrongFile.path);
      final wrong = SqlCipherVaultDatabase(databaseFile: wrongFile);
      await expectLater(
        wrong.open(databaseKey: Uint8List.fromList(List<int>.filled(32, 0xA5))),
        throwsA(anything),
      );
      expect(wrong.isOpen, isFalse);
    },
  );

  test('encrypted snapshot restores records and survives reopen', () async {
    final now = DateTime.utc(2026, 12, 24);
    final record = EncryptedRecord(
      id: 'synthetic-record-0001',
      category: 'password',
      schemaVersion: 2,
      keyEpoch: 1,
      revisionId: 'synthetic-revision-0001',
      nonce: List<int>.filled(12, 1),
      ciphertext: List<int>.filled(32, 2),
      authTag: List<int>.filled(16, 3),
      createdAtUtc: now,
      updatedAtUtc: now,
    );
    await database.insertRecord(record);
    final snapshot = await database.exportEncryptedSnapshot();
    final restoredFile = File('${temp.path}/restored.db');
    await database.closeAndPurge();
    database = SqlCipherVaultDatabase(databaseFile: restoredFile);
    await SqlCipherVaultDatabase.restoreEncryptedSnapshotInIsolate(
      databaseFile: restoredFile,
      databaseKey: key,
      snapshot: snapshot,
    );
    await database.open(databaseKey: key);
    final restored = await database.getRecord(record.id);
    expect(restored, isNotNull);
    expect(restored!.ciphertext, record.ciphertext);
    snapshot.fillRange(0, snapshot.length, 0);
  });

  test('database worker cannot be reused after lock cleanup', () async {
    final worker = IsolatedSqlCipherVaultDatabase(
      databaseFile: File('${temp.path}/worker.db'),
    );
    await worker.open(databaseKey: key);
    await worker.closeAndPurge();
    await expectLater(worker.listRecords(), throwsStateError);
    await worker.shutdown();
  });

  test(
    'restore recovery rolls back when process stops after moving old database',
    () async {
      await database.checkpoint();
      await database.closeAndPurge();
      const suffix = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      final previous = File('${databaseFile.path}.$suffix.previous');
      final staged = File('${databaseFile.path}.$suffix.restore');
      final marker = File('${databaseFile.path}.restore-pending');
      await databaseFile.rename(previous.path);
      await staged.writeAsBytes([1, 2, 3]);
      await marker.writeAsString(suffix, flush: true);

      await SqlCipherVaultDatabase.recoverInterruptedRestore(
        databaseFile: databaseFile,
      );
      expect(await databaseFile.exists(), isTrue);
      expect(await previous.exists(), isFalse);
      expect(await staged.exists(), isFalse);
      expect(await marker.exists(), isFalse);
      database = SqlCipherVaultDatabase(databaseFile: databaseFile);
      await database.open(databaseKey: key);
      expect(database.isOpen, isTrue);
    },
  );

  test(
    'restore recovery keeps installed snapshot and removes previous copy',
    () async {
      await database.checkpoint();
      const suffix = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
      final previous = File('${databaseFile.path}.$suffix.previous');
      final marker = File('${databaseFile.path}.restore-pending');
      await databaseFile.copy(previous.path);
      await marker.writeAsString(suffix, flush: true);

      await SqlCipherVaultDatabase.recoverInterruptedRestore(
        databaseFile: databaseFile,
      );
      expect(await databaseFile.exists(), isTrue);
      expect(await previous.exists(), isFalse);
      expect(await marker.exists(), isFalse);
    },
  );

  test('repository operations fail after lock closes the connection', () async {
    final index = SqlCipherLocalSearchIndex(database);
    await database.closeAndPurge();
    expect(() => index.search('anything'), throwsStateError);
  });
}
