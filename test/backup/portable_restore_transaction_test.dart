import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/backup/portable_restore_transaction.dart';

void main() {
  late Directory root;
  late Directory staged;
  late PortableRestoreTransaction transaction;

  setUp(() async {
    root = await Directory.systemTemp.createTemp('pv-restore-test-');
    staged = Directory('${root.path}/staged');
    await staged.create();
    transaction = PortableRestoreTransaction(supportDirectory: root);
    await File('${root.path}/personal-vault.pvault').writeAsString('{"old":true}');
    await File('${root.path}/personal-vault.db').writeAsBytes([1, 2, 3]);
    await Directory('${root.path}/documents/objects').create(recursive: true);
    await File('${root.path}/documents/objects/old.pvo').writeAsBytes([4]);
    await File('${staged.path}/personal-vault.pvault').writeAsString('{"new":true}');
    await File('${staged.path}/vault.db.enc').writeAsBytes([7, 8, 9]);
    await Directory('${staged.path}/documents/objects').create(recursive: true);
    await File('${staged.path}/documents/objects/new.pvo').writeAsBytes([10]);
  });

  tearDown(() async {
    if (await root.exists()) await root.delete(recursive: true);
  });

  test('installs staged vault paths after verifier succeeds', () async {
    await transaction.activate(stagedDirectory: staged, verifyInstalled: () async {
      expect(jsonDecode(await File('${root.path}/personal-vault.pvault').readAsString()), {'new': true});
      expect(await File('${root.path}/personal-vault.db').readAsBytes(), [7, 8, 9]);
      expect(await File('${root.path}/documents/objects/new.pvo').exists(), isTrue);
    });
    expect(await File('${root.path}/.pv-restore-transaction.json').exists(), isFalse);
    expect(await Directory('${root.path}/.pv-restore-rollback').exists(), isFalse);
  });

  test('rolls back when installed vault verification fails', () async {
    await expectLater(
      transaction.activate(stagedDirectory: staged, verifyInstalled: () async {
        throw StateError('simulated SQLCipher verification failure');
      }),
      throwsStateError,
    );
    expect(jsonDecode(await File('${root.path}/personal-vault.pvault').readAsString()), {'old': true});
    expect(await File('${root.path}/personal-vault.db').readAsBytes(), [1, 2, 3]);
    expect(await File('${root.path}/documents/objects/old.pvo').exists(), isTrue);
    expect(await File('${root.path}/.pv-restore-transaction.json').exists(), isFalse);
  });
}
