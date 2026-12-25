/// Explicit key-rotation lifecycle. This models progress and safety gates;
/// it does not itself re-encrypt data or revoke old envelopes.
enum RotationStatus {
  planned,
  preparing,
  rewrapping,
  verifying,
  committed,
  aborted,
}

class KeyRotation {
  const KeyRotation({
    required this.rotationId,
    required this.fromEpoch,
    required this.toEpoch,
    required this.status,
    required this.expectedObjects,
    required this.completedObjects,
  });

  final String rotationId;
  final int fromEpoch;
  final int toEpoch;
  final RotationStatus status;
  final int expectedObjects;
  final int completedObjects;

  KeyRotation start() {
    if (status != RotationStatus.planned ||
        toEpoch != fromEpoch + 1 ||
        expectedObjects < 0) {
      throw StateError('Invalid rotation start conditions.');
    }
    return _copy(status: RotationStatus.preparing);
  }

  KeyRotation beginRewrapping() {
    if (status != RotationStatus.preparing) {
      throw StateError('Rotation is not prepared.');
    }
    return _copy(status: RotationStatus.rewrapping);
  }

  KeyRotation recordRewrappedObject() {
    if (status != RotationStatus.rewrapping ||
        completedObjects >= expectedObjects) {
      throw StateError('No rewrap operation is currently expected.');
    }
    final count = completedObjects + 1;
    return _copy(
      completed: count,
      status: count == expectedObjects
          ? RotationStatus.verifying
          : RotationStatus.rewrapping,
    );
  }

  KeyRotation commit({
    required bool integrityVerified,
    required bool allDevicesPrepared,
  }) {
    if (status != RotationStatus.verifying ||
        completedObjects != expectedObjects ||
        !integrityVerified ||
        !allDevicesPrepared) {
      throw StateError('Rotation commit safety gates have not passed.');
    }
    return _copy(status: RotationStatus.committed);
  }

  KeyRotation abort() {
    if (status == RotationStatus.committed) {
      throw StateError('Committed rotation cannot be aborted.');
    }
    return _copy(status: RotationStatus.aborted);
  }

  KeyRotation _copy({RotationStatus? status, int? completed}) => KeyRotation(
    rotationId: rotationId,
    fromEpoch: fromEpoch,
    toEpoch: toEpoch,
    status: status ?? this.status,
    expectedObjects: expectedObjects,
    completedObjects: completed ?? completedObjects,
  );
}
