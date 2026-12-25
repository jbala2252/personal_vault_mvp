import 'dart:typed_data';

/// Boundary between Flutter/domain code and the native Rust crypto core.
/// Implementations must not retain caller-owned key buffers after a call.
abstract interface class CryptoProvider {
  Future<int> get abiVersion;
  Future<bool> get isNativeCoreAvailable;

  Future<Uint8List> randomBytes(int length);
  Future<Uint8List> deriveKek({
    required Uint8List passwordUtf8,
    required Uint8List salt,
  });
  Future<Uint8List> generateDek();
  Future<Uint8List> deriveCategoryKey({
    required Uint8List vaultKey,
    required Uint8List context,
  });
  Future<Uint8List> encryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List plaintext,
  });
  Future<Uint8List> decryptAead({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List ciphertextAndTag,
  });
  Future<Uint8List> wrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List dek,
  });
  Future<Uint8List> unwrapKey({
    required Uint8List kek,
    required Uint8List nonce,
    required Uint8List aad,
    required Uint8List wrappedDek,
  });
}
