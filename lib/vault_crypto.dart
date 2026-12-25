import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart';

/// Cryptographic core for the versioned Personal Vault envelope.
/// Uses established primitives; this is not a custom cipher.
class VaultCrypto {
  static const int formatVersion = 2;
  static const int argonMemoryKiB = 64 * 1024;
  static const int argonIterations = 3;
  static const int argonParallelism = 2;

  final Random _random = Random.secure();
  final AesGcm _aes = AesGcm.with256bits();

  List<int> _randomBytes(int length) =>
      List<int>.generate(length, (_) => _random.nextInt(256));

  Future<SecretKey> _deriveKek(String password, List<int> salt) async {
    final kdf = Argon2id(
      memory: argonMemoryKiB,
      iterations: argonIterations,
      parallelism: argonParallelism,
      hashLength: 32,
    );
    return kdf.deriveKeyFromPassword(password: password, nonce: salt);
  }

  Future<SecretBox> _wrap(List<int> bytes, SecretKey key) =>
      _aes.encrypt(bytes, secretKey: key, nonce: _randomBytes(12));

  Map<String, dynamic> _boxJson(SecretBox box) => {
    'nonce': base64Encode(box.nonce),
    'ciphertext': base64Encode(box.cipherText),
    'tag': base64Encode(box.mac.bytes),
  };

  SecretBox _boxFromJson(dynamic value) {
    if (value is! Map) throw const FormatException('Invalid encrypted box.');
    final map = Map<String, dynamic>.from(value);
    final nonce = base64Decode(map['nonce'] as String);
    final ciphertext = base64Decode(map['ciphertext'] as String);
    final tag = base64Decode(map['tag'] as String);
    if (nonce.length != 12 ||
        tag.length != 16 ||
        ciphertext.length > 10 * 1024 * 1024) {
      throw const FormatException('Invalid encrypted box dimensions.');
    }
    return SecretBox(ciphertext, nonce: nonce, mac: Mac(tag));
  }

  Future<VaultCreation> createVault({
    required String password,
    required Map<String, dynamic> payload,
  }) async {
    if (password.length < 14) {
      throw ArgumentError('Master password must be at least 14 characters.');
    }
    final salt = _randomBytes(16);
    final vaultKeyBytes = _randomBytes(32);
    final recoveryKeyBytes = _randomBytes(32);
    final kek = await _deriveKek(password, salt);
    final masterWrap = await _wrap(vaultKeyBytes, kek);
    final recoveryWrap = await _wrap(
      vaultKeyBytes,
      SecretKey(recoveryKeyBytes),
    );
    final payloadBox = await _wrap(
      utf8.encode(jsonEncode(payload)),
      SecretKey(vaultKeyBytes),
    );

    final envelope = <String, dynamic>{
      'version': formatVersion,
      'vaultId': _newVaultId(),
      'kdf': {
        'name': 'Argon2id',
        'memoryKiB': argonMemoryKiB,
        'iterations': argonIterations,
        'parallelism': argonParallelism,
        'salt': base64Encode(salt),
      },
      'keyWrap': _boxJson(masterWrap),
      'recoveryWrap': _boxJson(recoveryWrap),
      'payload': _boxJson(payloadBox),
      'revision': 1,
    };
    return VaultCreation(
      envelope: envelope,
      recoveryKey: base64Url.encode(recoveryKeyBytes).replaceAll('=', ''),
      session: VaultSession(
        payload: payload,
        vaultKeyBytes: vaultKeyBytes,
        envelope: envelope,
      ),
    );
  }

  Future<VaultSession> unlockWithPassword({
    required String password,
    required Map<String, dynamic> envelope,
  }) async {
    _validateEnvelope(envelope);
    final kdf = Map<String, dynamic>.from(envelope['kdf'] as Map);
    final salt = base64Decode(kdf['salt'] as String);
    if (salt.length != 16) throw const FormatException('Invalid salt.');
    final kek = await _deriveKek(password, salt);
    final List<int> keyBytes;
    try {
      keyBytes = await _aes.decrypt(
        _boxFromJson(envelope['keyWrap']),
        secretKey: kek,
      );
    } on SecretBoxAuthenticationError {
      throw const VaultUnlockAuthenticationException(
        VaultUnlockFailure.masterPasswordOrKeyWrap,
      );
    }
    return _openPayload(keyBytes, envelope);
  }

  /// Opens a vault using a 32-byte data key recovered from the operating
  /// system secure store after successful local device authentication.
  /// The key is device-bound and must never be synchronized to cloud storage.
  Future<VaultSession> unlockWithDeviceKey({
    required List<int> vaultKeyBytes,
    required Map<String, dynamic> envelope,
  }) async {
    _validateEnvelope(envelope);
    if (vaultKeyBytes.length != 32) {
      throw const FormatException('Invalid device key.');
    }
    return _openPayload(List<int>.from(vaultKeyBytes), envelope);
  }

  Future<VaultSession> unlockWithRecoveryKey({
    required String recoveryKey,
    required Map<String, dynamic> envelope,
  }) async {
    _validateEnvelope(envelope);
    // Text fields and clipboard managers may insert line breaks or spaces when
    // wrapping a 43-character Base64URL recovery key. Whitespace is not part
    // of the credential, so remove it without changing case or other bytes.
    final compact = recoveryKey.replaceAll(RegExp(r'\s+'), '');
    if (!RegExp(r'^[A-Za-z0-9_-]{43}=?$').hasMatch(compact)) {
      throw const FormatException('Recovery key must be a 256-bit Base64URL value.');
    }
    final normalized = base64Url.normalize(compact);
    final keyBytes = base64Url.decode(normalized);
    if (keyBytes.length != 32) {
      throw const FormatException('Invalid recovery key.');
    }
    final vaultKeyBytes = await _aes.decrypt(
      _boxFromJson(envelope['recoveryWrap']),
      secretKey: SecretKey(keyBytes),
    );
    return _openPayload(vaultKeyBytes, envelope);
  }

  Future<VaultSession> _openPayload(
    List<int> keyBytes,
    Map<String, dynamic> envelope,
  ) async {
    if (keyBytes.length != 32) {
      throw const FormatException('Invalid vault key.');
    }
    final List<int> clear;
    try {
      clear = await _aes.decrypt(
        _boxFromJson(envelope['payload']),
        secretKey: SecretKey(keyBytes),
      );
    } on SecretBoxAuthenticationError {
      throw const VaultUnlockAuthenticationException(
        VaultUnlockFailure.vaultPayloadAuthentication,
      );
    }
    final decoded = jsonDecode(utf8.decode(clear));
    if (decoded is! Map) throw const FormatException('Invalid vault payload.');
    return VaultSession(
      payload: Map<String, dynamic>.from(decoded),
      vaultKeyBytes: List<int>.from(keyBytes),
      envelope: Map<String, dynamic>.from(envelope),
    );
  }

  Future<Map<String, dynamic>> savePayload(
    VaultSession session,
    Map<String, dynamic> payload,
  ) async {
    final box = await _wrap(
      utf8.encode(jsonEncode(payload)),
      SecretKey(session.vaultKeyBytes),
    );
    final updated = Map<String, dynamic>.from(session.envelope)
      ..['payload'] = _boxJson(box)
      ..['revision'] = ((session.envelope['revision'] as int?) ?? 0) + 1;
    session.envelope = updated;
    session.payload = payload;
    return updated;
  }

  Future<Map<String, dynamic>> changeMasterPassword({
    required VaultSession session,
    required String newPassword,
  }) async {
    if (newPassword.length < 14) {
      throw ArgumentError('Master password must be at least 14 characters.');
    }
    final salt = _randomBytes(16);
    final kek = await _deriveKek(newPassword, salt);
    final wrap = await _wrap(session.vaultKeyBytes, kek);
    final updated = Map<String, dynamic>.from(session.envelope)
      ..['kdf'] = {
        'name': 'Argon2id',
        'memoryKiB': argonMemoryKiB,
        'iterations': argonIterations,
        'parallelism': argonParallelism,
        'salt': base64Encode(salt),
      }
      ..['keyWrap'] = _boxJson(wrap)
      ..['revision'] = ((session.envelope['revision'] as int?) ?? 0) + 1;
    session.envelope = updated;
    return updated;
  }

  /// Creates a replacement recovery credential without changing the vault DEK.
  /// The caller must verify the returned key against [envelope] before persisting it.
  Future<RecoveryKeyRotation> createRecoveryKeyRotation({
    required VaultSession session,
  }) async {
    final nextKey = _randomBytes(32);
    final nextEpoch = ((session.envelope['recoveryKeyEpoch'] as int?) ?? 0) + 1;
    final wrapped = await _wrap(session.vaultKeyBytes, SecretKey(nextKey));
    final candidate = Map<String, dynamic>.from(session.envelope)
      ..['recoveryWrap'] = _boxJson(wrapped)
      ..['recoveryKeyEpoch'] = nextEpoch
      ..['recoveryKeyStatus'] = 'verified'
      ..['recoveryKeyVerifiedAt'] = DateTime.now().toUtc().toIso8601String()
      ..['revision'] = ((session.envelope['revision'] as int?) ?? 0) + 1;
    final encoded = base64Url.encode(nextKey).replaceAll('=', '');
    return RecoveryKeyRotation(recoveryKey: encoded, candidateEnvelope: candidate);
  }

  /// Verifies a recovery key against an envelope without exposing the vault key.
  Future<bool> verifyRecoveryKey({
    required String recoveryKey,
    required Map<String, dynamic> envelope,
  }) async {
    try {
      final session = await unlockWithRecoveryKey(
        recoveryKey: recoveryKey,
        envelope: envelope,
      );
      session.clear();
      return true;
    } on Object {
      return false;
    }
  }

  String _newVaultId() =>
      base64Url.encode(_randomBytes(24)).replaceAll('=', '');

  void _validateEnvelope(Map<String, dynamic> envelope) {
    if (envelope['version'] != formatVersion) {
      throw const FormatException('Unsupported vault format version.');
    }
    final kdf = Map<String, dynamic>.from(envelope['kdf'] as Map);
    if (kdf['name'] != 'Argon2id' ||
        kdf['memoryKiB'] != argonMemoryKiB ||
        kdf['iterations'] != argonIterations ||
        kdf['parallelism'] != argonParallelism) {
      throw const FormatException('Unsupported key-derivation parameters.');
    }
    _boxFromJson(envelope['keyWrap']);
    _boxFromJson(envelope['recoveryWrap']);
    _boxFromJson(envelope['payload']);
  }
}


enum VaultUnlockFailure {
  /// The supplied password did not authenticate the password-wrapped vault key,
  /// or the key-wrap fields in the imported envelope were altered.
  masterPasswordOrKeyWrap,

  /// The password-wrapped key was accepted, but the encrypted envelope payload
  /// did not authenticate with that key. This indicates envelope inconsistency.
  vaultPayloadAuthentication,
}

class VaultUnlockAuthenticationException implements Exception {
  const VaultUnlockAuthenticationException(this.failure);

  final VaultUnlockFailure failure;

  @override
  String toString() => switch (failure) {
    VaultUnlockFailure.masterPasswordOrKeyWrap =>
      'Master password did not authenticate the vault key (key-wrap check).',
    VaultUnlockFailure.vaultPayloadAuthentication =>
      'Vault key was accepted, but encrypted vault metadata failed authentication (payload check).',
  };
}

class VaultCreation {
  VaultCreation({
    required this.envelope,
    required this.recoveryKey,
    required this.session,
  });
  final Map<String, dynamic> envelope;
  final String recoveryKey;
  final VaultSession session;
}

class VaultSession {
  VaultSession({
    required this.payload,
    required this.vaultKeyBytes,
    required this.envelope,
  });
  Map<String, dynamic> payload;
  final List<int> vaultKeyBytes;
  Map<String, dynamic> envelope;

  /// Best-effort overwrite; Dart/VM may retain copies in memory.
  void clear() {
    for (var i = 0; i < vaultKeyBytes.length; i++) {
      vaultKeyBytes[i] = 0;
    }
    payload.clear();
    envelope.clear();
  }
}

class RecoveryKeyRotation {
  const RecoveryKeyRotation({
    required this.recoveryKey,
    required this.candidateEnvelope,
  });

  final String recoveryKey;
  final Map<String, dynamic> candidateEnvelope;
}
