import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/backup/vault_backup_bundle.dart';
import 'package:personal_vault/vault_crypto.dart';

void main() {
  test('portable bundle JSON round-trip preserves a password-unlockable envelope', () async {
    const password = 'synthetic-master-password-2026';
    final crypto = VaultCrypto();
    final created = await crypto.createVault(
      password: password,
      payload: <String, dynamic>{'entries': <dynamic>[]},
    );
    final bundle = VaultBackupBundle(
      vaultEnvelope: Map<String, dynamic>.from(created.envelope),
      encryptedDatabaseSnapshot: Uint8List.fromList(<int>[1, 2, 3, 4]),
      documentObjects: const [],
    );

    final encoded = bundle.encode();
    final decoded = VaultBackupBundle.decode(encoded);
    final restoredSession = await crypto.unlockWithPassword(
      password: password,
      envelope: decoded.vaultEnvelope!,
    );

    expect(restoredSession.envelope['vaultId'], created.envelope['vaultId']);
    expect(restoredSession.payload, <String, dynamic>{'entries': <dynamic>[]});
    expect(restoredSession.vaultKeyBytes, created.session.vaultKeyBytes);

    restoredSession.clear();
    created.session.clear();
    encoded.fillRange(0, encoded.length, 0);
  });

  test('portable envelope reports key-wrap and payload authentication separately', () async {
    const password = 'synthetic-master-password-2026';
    final crypto = VaultCrypto();
    final created = await crypto.createVault(
      password: password,
      payload: <String, dynamic>{'entries': <dynamic>[]},
    );

    await expectLater(
      crypto.unlockWithPassword(
        password: 'incorrect-synthetic-password',
        envelope: created.envelope,
      ),
      throwsA(isA<VaultUnlockAuthenticationException>().having(
        (e) => e.failure,
        'failure',
        VaultUnlockFailure.masterPasswordOrKeyWrap,
      )),
    );
    created.session.clear();
  });
}
