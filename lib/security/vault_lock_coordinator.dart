import '../core/vault_lifecycle.dart';

/// Components that may retain plaintext, database handles or native secrets.
abstract interface class LockParticipant {
  String get name;
  Future<void> prepareForLock();
}

/// Coordinates deterministic lock cleanup. A lock is not reported successful
/// until every participant has completed cleanup. Failure leaves the vault in
/// an error/locking state so callers cannot assume secrets were purged.
class VaultLockCoordinator {
  VaultLockCoordinator({
    required List<LockParticipant> participants,
    required this.setLifecycle,
  }) : _participants = List<LockParticipant>.unmodifiable(participants);

  final List<LockParticipant> _participants;
  final void Function(VaultLifecycle state) setLifecycle;
  bool _running = false;

  Future<void> lock() async {
    if (_running) {
      throw StateError('A vault lock operation is already running.');
    }
    _running = true;
    setLifecycle(VaultLifecycle.locking);
    try {
      for (final participant in _participants) {
        try {
          await participant.prepareForLock();
        } catch (error) {
          setLifecycle(VaultLifecycle.error);
          throw VaultLockException(participant.name, error);
        }
      }
      setLifecycle(VaultLifecycle.locked);
    } finally {
      _running = false;
    }
  }
}

class VaultLockException implements Exception {
  const VaultLockException(this.failedParticipant, this.cause);
  final String failedParticipant;
  final Object cause;
  @override
  String toString() =>
      'Vault lock cleanup failed at $failedParticipant: $cause';
}
