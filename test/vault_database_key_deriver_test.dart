import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/security/vault_database_key_deriver.dart';

void main() {
  group('VaultDatabaseKeyDeriver', () {
    test('derives a stable 32-byte key for the same vault root key', () async {
      final deriver = VaultDatabaseKeyDeriver();
      final root = List<int>.generate(32, (index) => index);
      final first = await deriver.derive(root);
      final second = await deriver.derive(root);
      expect(first, hasLength(32));
      expect(second, first);
      first.fillRange(0, first.length, 0);
      second.fillRange(0, second.length, 0);
    });

    test('different vault root keys produce different database keys', () async {
      final deriver = VaultDatabaseKeyDeriver();
      final first = await deriver.derive(List<int>.filled(32, 1));
      final second = await deriver.derive(List<int>.filled(32, 2));
      expect(first, isNot(equals(second)));
      first.fillRange(0, first.length, 0);
      second.fillRange(0, second.length, 0);
    });

    test('rejects a root key with an invalid length', () async {
      final deriver = VaultDatabaseKeyDeriver();
      expect(deriver.derive(List<int>.filled(31, 0)), throwsArgumentError);
    });
  });
}
