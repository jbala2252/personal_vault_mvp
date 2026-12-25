import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

/// Derives a dedicated SQLCipher key from the already-unlocked random vault
/// root key. The master password is never used directly as a database key.
class VaultDatabaseKeyDeriver {
  static const _context = 'personal-vault/sqlcipher/database-key/v1';
  static const int keyLength = 32;

  Future<Uint8List> derive(List<int> vaultRootKey) async {
    if (vaultRootKey.length != 32) {
      throw ArgumentError('Vault root key must be exactly 32 bytes.');
    }
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: keyLength);
    final derived = await hkdf.deriveKey(
      secretKey: SecretKey(vaultRootKey),
      nonce: Uint8List(32),
      info: utf8.encode(_context),
    );
    final bytes = await derived.extractBytes();
    if (bytes.length != keyLength) {
      throw StateError('Unexpected database-key length.');
    }
    final result = Uint8List.fromList(bytes);
    if (bytes is Uint8List) bytes.fillRange(0, bytes.length, 0);
    return result;
  }
}
