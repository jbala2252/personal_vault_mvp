import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import '../core/crypto_provider.dart';

/// Produces a portable, passphrase-protected backup of an already encrypted
/// vault snapshot. The snapshot itself must contain ciphertext-only records.
/// This class never writes plaintext to disk; callers own the file picker and
/// destination write. Keep the in-memory snapshot lifetime as short as possible.
class EncryptedBackupService {
  EncryptedBackupService(CryptoProvider _) : _random = Random.secure();

  // Portable backups deliberately use the same audited Dart cryptography
  // implementation on every platform. The native Rust provider remains the
  // vault's native boundary, but is not used for the portable file envelope.
  final Random _random;
  final Argon2id _kdf = Argon2id(
    memory: 64 * 1024,
    iterations: 3,
    parallelism: 2,
    hashLength: 32,
  );
  final AesGcm _aead = AesGcm.with256bits();
  static const int formatVersion = 1;
  static const int maxSnapshotBytes = 128 * 1024 * 1024;
  static const String _magic = 'PVAULT-BACKUP';

  Future<Uint8List> create({
    required String vaultId,
    required String recoveryPassphrase,
    required Uint8List encryptedSnapshot,
  }) async {
    _validateVaultId(vaultId);
    _validatePassphrase(recoveryPassphrase);
    if (encryptedSnapshot.isEmpty ||
        encryptedSnapshot.length > maxSnapshotBytes) {
      throw ArgumentError('Snapshot must be between 1 byte and 128 MiB.');
    }

    final salt = _randomBytes(16);
    final dataNonce = _randomBytes(12);
    final wrapNonce = _randomBytes(12);
    final passphraseBytes = Uint8List.fromList(utf8.encode(recoveryPassphrase));
    Uint8List? kek;
    Uint8List? dek;
    try {
      kek = await _deriveKek(passphraseBytes, salt);
      dek = _randomBytes(32);
      final aad = _aad(vaultId);
      final encrypted = await _encrypt(dek, dataNonce, aad, encryptedSnapshot);
      final wrappedDek = await _encrypt(kek, wrapNonce, aad, dek);
      final envelope = <String, Object>{
        'magic': _magic,
        'version': formatVersion,
        'vaultId': vaultId,
        'kdf': 'Argon2id',
        'kdfProfile': 'argon2id-m64-t3-p2',
        'salt': base64Encode(salt),
        'dataNonce': base64Encode(dataNonce),
        'wrapNonce': base64Encode(wrapNonce),
        'wrappedDek': base64Encode(wrappedDek),
        'ciphertext': base64Encode(encrypted),
      };
      return Uint8List.fromList(utf8.encode(jsonEncode(envelope)));
    } finally {
      passphraseBytes.fillRange(0, passphraseBytes.length, 0);
      kek?.fillRange(0, kek.length, 0);
      dek?.fillRange(0, dek.length, 0);
    }
  }

  Future<Uint8List> restore({
    required Uint8List backupBytes,
    String? expectedVaultId,
    required String recoveryPassphrase,
  }) async {
    if (expectedVaultId != null) _validateVaultId(expectedVaultId);
    _validatePassphrase(recoveryPassphrase);
    if (backupBytes.isEmpty || backupBytes.length > maxSnapshotBytes * 2) {
      throw const FormatException(
        'Backup file is empty or exceeds the size limit.',
      );
    }
    final Object? decoded;
    try {
      decoded = jsonDecode(utf8.decode(backupBytes));
    } on FormatException {
      throw const FormatException('Backup file is not valid UTF-8 JSON.');
    }
    if (decoded is! Map<String, dynamic> ||
        decoded['magic'] != _magic ||
        decoded['version'] != formatVersion ||
        decoded['kdf'] != 'Argon2id' ||
        decoded['kdfProfile'] != 'argon2id-m64-t3-p2' ||
        decoded['vaultId'] is! String ||
        (expectedVaultId != null && decoded['vaultId'] != expectedVaultId)) {
      throw const FormatException(
        'Unsupported backup or vault identity mismatch.',
      );
    }
    final map = decoded;
    final backupVaultId = map['vaultId'] as String;
    _validateVaultId(backupVaultId);
    Uint8List bytes(String key, int expectedLength, {int? maxLength}) {
      final raw = map[key];
      if (raw is! String) throw FormatException('Missing backup field: $key');
      final value = base64Decode(raw);
      if (value.length < expectedLength ||
          (maxLength != null && value.length > maxLength)) {
        throw FormatException('Invalid backup field dimensions: $key');
      }
      return Uint8List.fromList(value);
    }

    final salt = bytes('salt', 16, maxLength: 16);
    final dataNonce = bytes('dataNonce', 12, maxLength: 12);
    final wrapNonce = bytes('wrapNonce', 12, maxLength: 12);
    final wrappedDek = bytes('wrappedDek', 48, maxLength: 48);
    final ciphertext = bytes(
      'ciphertext',
      16,
      maxLength: maxSnapshotBytes + 16,
    );
    final passphraseBytes = Uint8List.fromList(utf8.encode(recoveryPassphrase));
    Uint8List? kek;
    Uint8List? dek;
    try {
      kek = await _deriveKek(passphraseBytes, salt);
      final aad = _aad(backupVaultId);
      try {
        dek = await _decrypt(kek, wrapNonce, aad, wrappedDek);
      } on SecretBoxAuthenticationError {
        throw const FormatException(
          'Backup passphrase or wrapped backup key is invalid.',
        );
      }
      try {
        return await _decrypt(dek, dataNonce, aad, ciphertext);
      } on SecretBoxAuthenticationError {
        throw const FormatException(
          'Backup authentication failed: encrypted contents were modified or corrupted.',
        );
      }
    } finally {
      passphraseBytes.fillRange(0, passphraseBytes.length, 0);
      kek?.fillRange(0, kek.length, 0);
      dek?.fillRange(0, dek.length, 0);
    }
  }

  Uint8List _randomBytes(int length) =>
      Uint8List.fromList(List<int>.generate(length, (_) => _random.nextInt(256)));

  Future<Uint8List> _deriveKek(Uint8List password, Uint8List salt) async {
    final key = await _kdf.deriveKeyFromPassword(
      password: utf8.decode(password),
      nonce: salt,
    );
    return Uint8List.fromList(await key.extractBytes());
  }

  Future<Uint8List> _encrypt(
    Uint8List key,
    Uint8List nonce,
    Uint8List aad,
    Uint8List plaintext,
  ) async {
    final box = await _aead.encrypt(
      plaintext,
      secretKey: SecretKey(key),
      nonce: nonce,
      aad: aad,
    );
    return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  }

  Future<Uint8List> _decrypt(
    Uint8List key,
    Uint8List nonce,
    Uint8List aad,
    Uint8List ciphertextAndTag,
  ) async {
    if (ciphertextAndTag.length < 16) {
      throw const FormatException('Encrypted backup field is truncated.');
    }
    final split = ciphertextAndTag.length - 16;
    final box = SecretBox(
      ciphertextAndTag.sublist(0, split),
      nonce: nonce,
      mac: Mac(ciphertextAndTag.sublist(split)),
    );
    final clear = await _aead.decrypt(
      box,
      secretKey: SecretKey(key),
      aad: aad,
    );
    return Uint8List.fromList(clear);
  }

  Uint8List _aad(String vaultId) =>
      Uint8List.fromList(utf8.encode('$_magic|$formatVersion|$vaultId'));

  void _validateVaultId(String value) {
    if (!RegExp(r'^[A-Za-z0-9_-]{16,128}$').hasMatch(value)) {
      throw ArgumentError('Vault ID must be an opaque identifier.');
    }
  }

  void _validatePassphrase(String value) {
    if (utf8.encode(value).length < 16 || utf8.encode(value).length > 4096) {
      throw ArgumentError(
        'Recovery passphrase must contain 16..4096 UTF-8 bytes.',
      );
    }
  }
}
