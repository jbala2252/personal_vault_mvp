import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/vault_crypto.dart';

void main() {
  late VaultCrypto crypto;
  setUp(() => crypto = VaultCrypto());

  test('creates a vault that opens with its master password', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {
        'entries': [
          {'title': 'sample', 'secret': 'not-plaintext'},
        ],
      },
    );
    final opened = await crypto.unlockWithPassword(
      password: 'correct horse battery staple 2026',
      envelope: created.envelope,
    );
    expect(opened.payload['entries'], hasLength(1));
    expect(opened.payload['entries'][0]['secret'], 'not-plaintext');
    expect(created.envelope.toString(), isNot(contains('not-plaintext')));
    expect(
      created.envelope['vaultId'],
      matches(RegExp(r'^[A-Za-z0-9_-]{16,128}$')),
    );
  });

  test('recovery key opens the same vault', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {
        'entries': [
          {'secret': 'recovered'},
        ],
      },
    );
    final opened = await crypto.unlockWithRecoveryKey(
      recoveryKey: created.recoveryKey,
      envelope: created.envelope,
    );
    expect(opened.payload['entries'][0]['secret'], 'recovered');
  });

  test('recovery key accepts clipboard line wrapping but not altered characters', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {'entries': <dynamic>[]},
    );
    final key = created.recoveryKey;
    final wrapped = '${key.substring(0, 20)}\n${key.substring(20)}';
    final opened = await crypto.unlockWithRecoveryKey(
      recoveryKey: wrapped,
      envelope: created.envelope,
    );
    expect(opened.payload['entries'], isEmpty);
    await expectLater(
      crypto.unlockWithRecoveryKey(
        recoveryKey: '${key.substring(0, 42)}A',
        envelope: created.envelope,
      ),
      throwsA(anything),
    );
  });

  test('recovery key rotation verifies new key and invalidates old key', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {'entries': <dynamic>[]},
    );
    final rotation = await crypto.createRecoveryKeyRotation(session: created.session);
    expect(await crypto.verifyRecoveryKey(
      recoveryKey: rotation.recoveryKey, envelope: rotation.candidateEnvelope,
    ), isTrue);
    expect(await crypto.verifyRecoveryKey(
      recoveryKey: created.recoveryKey, envelope: rotation.candidateEnvelope,
    ), isFalse);
    expect(await crypto.verifyRecoveryKey(
      recoveryKey: rotation.recoveryKey, envelope: created.envelope,
    ), isFalse);
    created.session.envelope = rotation.candidateEnvelope;
    final recovered = await crypto.unlockWithRecoveryKey(
      recoveryKey: rotation.recoveryKey, envelope: created.session.envelope,
    );
    expect(recovered.payload['entries'], isEmpty);
  });

  test('wrong password and tampering are rejected', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {'entries': <dynamic>[]},
    );
    expect(
      () => crypto.unlockWithPassword(
        password: 'wrong password',
        envelope: created.envelope,
      ),
      throwsA(anything),
    );
    final tampered = Map<String, dynamic>.from(created.envelope);
    tampered['payload'] = Map<String, dynamic>.from(
      created.envelope['payload'] as Map,
    )..['ciphertext'] = 'AAAA';
    expect(
      () => crypto.unlockWithPassword(
        password: 'correct horse battery staple 2026',
        envelope: tampered,
      ),
      throwsA(anything),
    );
  });

  test(
    'master password can be changed without changing vault contents',
    () async {
      final created = await crypto.createVault(
        password: 'correct horse battery staple 2026',
        payload: {
          'entries': [
            {'secret': 'still here'},
          ],
        },
      );
      await crypto.changeMasterPassword(
        session: created.session,
        newPassword: 'a different strong passphrase 2026',
      );
      final opened = await crypto.unlockWithPassword(
        password: 'a different strong passphrase 2026',
        envelope: created.session.envelope,
      );
      expect(opened.payload['entries'][0]['secret'], 'still here');
      expect(
        () => crypto.unlockWithPassword(
          password: 'correct horse battery staple 2026',
          envelope: created.session.envelope,
        ),
        throwsA(anything),
      );
    },
  );
}
