import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/vault_crypto.dart';

void main() {
  late VaultCrypto crypto;
  setUp(() => crypto = VaultCrypto());

  test('creates a vault that opens with its master password', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {'entries': [{'title': 'sample', 'secret': 'not-plaintext'}]},
    );
    final opened = await crypto.unlockWithPassword(
      password: 'correct horse battery staple 2026',
      envelope: created.envelope,
    );
    expect(opened.payload['entries'], hasLength(1));
    expect(opened.payload['entries'][0]['secret'], 'not-plaintext');
    expect(created.envelope.toString(), isNot(contains('not-plaintext')));
  });

  test('recovery key opens the same vault', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {'entries': [{'secret': 'recovered'}]},
    );
    final opened = await crypto.unlockWithRecoveryKey(
      recoveryKey: created.recoveryKey,
      envelope: created.envelope,
    );
    expect(opened.payload['entries'][0]['secret'], 'recovered');
  });

  test('wrong password and tampering are rejected', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {'entries': <dynamic>[]},
    );
    expect(
      () => crypto.unlockWithPassword(password: 'wrong password', envelope: created.envelope),
      throwsA(anything),
    );
    final tampered = Map<String, dynamic>.from(created.envelope);
    tampered['payload'] = Map<String, dynamic>.from(created.envelope['payload'] as Map)
      ..['ciphertext'] = 'AAAA';
    expect(
      () => crypto.unlockWithPassword(password: 'correct horse battery staple 2026', envelope: tampered),
      throwsA(anything),
    );
  });

  test('master password can be changed without changing vault contents', () async {
    final created = await crypto.createVault(
      password: 'correct horse battery staple 2026',
      payload: {'entries': [{'secret': 'still here'}]},
    );
    await crypto.changeMasterPassword(session: created.session, newPassword: 'a different strong passphrase 2026');
    final opened = await crypto.unlockWithPassword(
      password: 'a different strong passphrase 2026',
      envelope: created.session.envelope,
    );
    expect(opened.payload['entries'][0]['secret'], 'still here');
    expect(
      () => crypto.unlockWithPassword(password: 'correct horse battery staple 2026', envelope: created.session.envelope),
      throwsA(anything),
    );
  });
}
