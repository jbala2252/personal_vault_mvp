import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/core/rust_crypto_provider.dart';

void main() {
  final libraryPath = Platform.environment['PVAULT_TEST_LIBRARY'];
  if (libraryPath == null ||
      libraryPath.isEmpty ||
      !File(libraryPath).existsSync()) {
    test(
      'Rust FFI integration requires PVAULT_TEST_LIBRARY',
      () {},
      skip: 'Native CI artifact path not supplied.',
    );
    return;
  }

  late RustCryptoProvider crypto;
  setUpAll(() {
    crypto = RustCryptoProvider(library: ffi.DynamicLibrary.open(libraryPath));
  });

  test(
    'ABI v2, CSPRNG, Argon2id, DEK wrapping and AES-GCM round-trip',
    () async {
      expect(await crypto.abiVersion, 2);
      expect(await crypto.isNativeCoreAvailable, isTrue);
      final randomA = await crypto.randomBytes(32);
      final randomB = await crypto.randomBytes(32);
      expect(randomA, isNot(equals(randomB)));

      final kek = await crypto.deriveKek(
        passwordUtf8: Uint8List.fromList(
          'synthetic-only-test-passphrase'.codeUnits,
        ),
        salt: Uint8List.fromList(List<int>.generate(16, (i) => i + 1)),
      );
      final dek = await crypto.generateDek();
      final categoryKey = await crypto.deriveCategoryKey(
        vaultKey: dek,
        context: Uint8List.fromList('synthetic/category/password'.codeUnits),
      );
      expect(categoryKey.length, 32);
      final nonce = await crypto.randomBytes(12);
      final aad = Uint8List.fromList('record:test:v2'.codeUnits);
      final clear = Uint8List.fromList('synthetic fixture payload'.codeUnits);
      final encrypted = await crypto.encryptAead(
        key: dek,
        nonce: nonce,
        aad: aad,
        plaintext: clear,
      );
      final decrypted = await crypto.decryptAead(
        key: dek,
        nonce: nonce,
        aad: aad,
        ciphertextAndTag: encrypted,
      );
      expect(decrypted, clear);

      final wrapNonce = await crypto.randomBytes(12);
      final wrapped = await crypto.wrapKey(
        kek: kek,
        nonce: wrapNonce,
        aad: aad,
        dek: dek,
      );
      final unwrapped = await crypto.unwrapKey(
        kek: kek,
        nonce: wrapNonce,
        aad: aad,
        wrappedDek: wrapped,
      );
      expect(unwrapped, dek);

      final tampered = Uint8List.fromList(encrypted);
      tampered[0] ^= 1;
      await expectLater(
        crypto.decryptAead(
          key: dek,
          nonce: nonce,
          aad: aad,
          ciphertextAndTag: tampered,
        ),
        throwsStateError,
      );
      final wrongAad = Uint8List.fromList('wrong-context'.codeUnits);
      await expectLater(
        crypto.decryptAead(
          key: dek,
          nonce: nonce,
          aad: wrongAad,
          ciphertextAndTag: encrypted,
        ),
        throwsStateError,
      );

      for (final value in [
        randomA,
        randomB,
        kek,
        dek,
        categoryKey,
        nonce,
        aad,
        clear,
        encrypted,
        decrypted,
        wrapNonce,
        wrapped,
        unwrapped,
        tampered,
        wrongAad,
      ]) {
        value.fillRange(0, value.length, 0);
      }
    },
  );
}
