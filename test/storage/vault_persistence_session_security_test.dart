import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/security/vault_database_key_deriver.dart';
import 'package:personal_vault/storage/sqlcipher_vault_database.dart';
import 'package:personal_vault/storage/vault_persistence_session.dart';
import 'package:personal_vault/vault_crypto.dart';

import '../support/crypto_provider_fixture.dart';

void main() {
  late Directory temp;
  late File databaseFile;
  late Uint8List rootKey;
  final crypto = CryptoProviderFixture();

  VaultSession newSession() => VaultSession(
    payload: <String, dynamic>{},
    vaultKeyBytes: Uint8List.fromList(rootKey),
    envelope: <String, dynamic>{'vaultId': 'synthetic-vault-00000001'},
  );

  setUp(() async {
    rootKey = Uint8List.fromList(List<int>.generate(32, (i) => i + 11));
    temp = await Directory.systemTemp.createTemp('pvault-session-security-');
    databaseFile = File('${temp.path}/vault.db');
  });

  tearDown(() async {
    rootKey.fillRange(0, rootKey.length, 0);
    if (await temp.exists()) await temp.delete(recursive: true);
  });

  test(
    'legacy migration resumes after an interruption between committed entries',
    () async {
      final first = <String, dynamic>{
        'id': 'synthetic-1',
        'category': 'password',
        'title': 'Fixture one',
        'secret': 'not-real',
      };
      final second = <String, dynamic>{
        'id': 'synthetic-2',
        'category': 'note',
        'title': 'Fixture two',
        'secret': 'not-real',
      };

      var session = await VaultPersistenceSession.open(
        databaseFile: databaseFile,
        session: newSession(),
        cryptoProvider: crypto,
      );
      await session.migrateLegacyEntries([
        first,
      ]); // Simulate process termination after first commit.
      await session.closeAndPurge();

      session = await VaultPersistenceSession.open(
        databaseFile: databaseFile,
        session: newSession(),
        cryptoProvider: crypto,
      );
      await session.migrateLegacyEntries([first, second]);
      final entries = await session.loadEntries();
      expect(entries.map((e) => e['id']).toSet(), {
        'synthetic-1',
        'synthetic-2',
      });
      expect(entries, hasLength(2));
      await session.closeAndPurge();
    },
  );

  test('record tampering is rejected during authenticated read', () async {
    final session = await VaultPersistenceSession.open(
      databaseFile: databaseFile,
      session: newSession(),
      cryptoProvider: crypto,
    );
    await session.upsertEntry({
      'id': 'synthetic-tamper',
      'category': 'password',
      'title': 'Synthetic',
      'secret': 'not-real',
    });
    await session.closeAndPurge();

    final databaseKey = await VaultDatabaseKeyDeriver().derive(rootKey);
    final raw = SqlCipherVaultDatabase(databaseFile: databaseFile);
    await raw.open(databaseKey: databaseKey);
    try {
      final row = raw.connectionForRepositories.select(
        'SELECT ciphertext FROM vault_records WHERE id = ?',
        ['synthetic-tamper'],
      ).single;
      final ciphertext = Uint8List.fromList(row['ciphertext'] as Uint8List);
      ciphertext[0] ^=
          1; // Corrupt the wrapped-DEK nonce; GCM authentication must fail.
      raw.connectionForRepositories.execute(
        'UPDATE vault_records SET ciphertext = ? WHERE id = ?',
        [ciphertext, 'synthetic-tamper'],
      );
    } finally {
      await raw.closeAndPurge();
      databaseKey.fillRange(0, databaseKey.length, 0);
    }

    final reopened = await VaultPersistenceSession.open(
      databaseFile: databaseFile,
      session: newSession(),
      cryptoProvider: crypto,
    );
    await expectLater(reopened.loadEntries(), throwsA(anything));
    await reopened.closeAndPurge();
  });

  test('session rejects operations after lock cleanup', () async {
    final session = await VaultPersistenceSession.open(
      databaseFile: databaseFile,
      session: newSession(),
      cryptoProvider: crypto,
    );
    await session.closeAndPurge();
    await expectLater(session.loadEntries(), throwsStateError);
  });
}
