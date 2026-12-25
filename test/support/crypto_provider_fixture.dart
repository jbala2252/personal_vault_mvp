import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:personal_vault/core/crypto_provider.dart';

/// Test fixture using the maintained Dart cryptography package. This is not
/// the application's production provider and is never included in release code.
class CryptoProviderFixture implements CryptoProvider {
  final _aes = AesGcm.with256bits();

  @override
  Future<int> get abiVersion async => 2;
  @override
  Future<bool> get isNativeCoreAvailable async => true;

  @override
  Future<Uint8List> randomBytes(int length) async {
    final random = Random.secure();
    return Uint8List.fromList(
      List<int>.generate(length, (_) => random.nextInt(256)),
    );
  }

  @override
  Future<Uint8List> deriveKek({
    required Uint8List passwordUtf8,
    required Uint8List salt,
  }) async => throw UnsupportedError('Not used by persistence-session tests.');

  @override
  Future<Uint8List> generateDek() => randomBytes(32);

  @override
  Future<Uint8List> deriveCategoryKey({
    required Uint8List vaultKey,
    required Uint8List context,
  }) async {
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final key = await hkdf.deriveKey(
      secretKey: SecretKey(vaultKey),
      nonce: Uint8List(32),
      info: context,
    );
    return Uint8List.fromList(await key.extractBytes());
  }

  @override
  Future<Uint8List> encryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List plaintext,
  }) async {
    final box = await _aes.encrypt(
      plaintext,
      secretKey: SecretKey(key),
      nonce: nonce,
      aad: aad,
    );
    return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  }

  @override
  Future<Uint8List> decryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List ciphertextAndTag,
  }) async {
    if (ciphertextAndTag.length < 16) {
      throw const FormatException('Truncated AEAD payload.');
    }
    final split = ciphertextAndTag.length - 16;
    final box = SecretBox(
      ciphertextAndTag.sublist(0, split),
      nonce: nonce,
      mac: Mac(ciphertextAndTag.sublist(split)),
    );
    return Uint8List.fromList(
      await _aes.decrypt(box, secretKey: SecretKey(key), aad: aad),
    );
  }

  @override
  Future<Uint8List> wrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List dek,
  }) => encryptAead(key: kek, nonce: nonce, aad: aad, plaintext: dek);

  @override
  Future<Uint8List> unwrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List wrappedDek,
  }) => decryptAead(
    key: kek,
    nonce: nonce,
    aad: aad,
    ciphertextAndTag: wrappedDek,
  );
}
