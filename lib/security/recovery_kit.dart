import 'dart:typed_data';

/// Recovery protocol metadata. The recovery secret itself must be generated,
/// encoded, displayed and consumed only by the audited crypto boundary; this
/// class intentionally never stores secret bytes or a plaintext phrase.
enum RecoveryKitStatus { draft, displayed, verified, revoked }

class RecoveryKitRecord {
  const RecoveryKitRecord({
    required this.kitId,
    required this.formatVersion,
    required this.keyEpoch,
    required this.createdAt,
    required this.status,
    required this.verificationAttempts,
  });

  final String kitId;
  final int formatVersion;
  final int keyEpoch;
  final DateTime createdAt;
  final RecoveryKitStatus status;
  final int verificationAttempts;

  RecoveryKitRecord markDisplayed() {
    if (status != RecoveryKitStatus.draft) {
      throw StateError('Kit is not a draft.');
    }
    return _copy(status: RecoveryKitStatus.displayed);
  }

  RecoveryKitRecord recordVerification({required bool passed}) {
    if (status != RecoveryKitStatus.displayed) {
      throw StateError('Only a displayed kit can be verified.');
    }
    return _copy(
      status: passed ? RecoveryKitStatus.verified : RecoveryKitStatus.displayed,
      attempts: verificationAttempts + 1,
    );
  }

  RecoveryKitRecord revoke() => _copy(status: RecoveryKitStatus.revoked);

  RecoveryKitRecord _copy({RecoveryKitStatus? status, int? attempts}) =>
      RecoveryKitRecord(
        kitId: kitId,
        formatVersion: formatVersion,
        keyEpoch: keyEpoch,
        createdAt: createdAt,
        status: status ?? this.status,
        verificationAttempts: attempts ?? verificationAttempts,
      );
}

abstract interface class RecoveryCryptography {
  /// Creates a recovery envelope for the current vault key epoch.
  /// Implementations must return opaque ciphertext, never a stored plaintext key.
  Future<Uint8List> createRecoveryEnvelope({required int keyEpoch});
  Future<bool> verifyRecoveryMaterial({
    required Uint8List envelope,
    required String userInput,
  });
}
