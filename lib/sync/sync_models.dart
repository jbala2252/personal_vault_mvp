import 'dart:typed_data';

enum SyncOperationType { upsert, delete, documentVersion, keyRotation }

enum SyncConflictKind {
  concurrentRevision,
  missingBaseRevision,
  tombstoneConflict,
}

/// HLC timestamp. Physical time is advisory; logical counter breaks ties.
class HybridLogicalClock implements Comparable<HybridLogicalClock> {
  const HybridLogicalClock(this.physicalMillis, this.logical, this.deviceId);
  final int physicalMillis;
  final int logical;
  final String deviceId;

  @override
  int compareTo(HybridLogicalClock other) {
    final p = physicalMillis.compareTo(other.physicalMillis);
    if (p != 0) return p;
    final l = logical.compareTo(other.logical);
    return l != 0 ? l : deviceId.compareTo(other.deviceId);
  }

  Map<String, Object> toJson() => {
    'p': physicalMillis,
    'l': logical,
    'd': deviceId,
  };

  factory HybridLogicalClock.fromJson(Map<String, dynamic> json) =>
      HybridLogicalClock(
        json['p'] as int,
        json['l'] as int,
        json['d'] as String,
      );
}

class HybridLogicalClockSource {
  HybridLogicalClockSource(this.deviceId, {int Function()? nowMillis})
    : _now = nowMillis ?? (() => DateTime.now().toUtc().millisecondsSinceEpoch);
  final String deviceId;
  final int Function() _now;
  int _physical = 0;
  int _logical = 0;

  HybridLogicalClock tick([HybridLogicalClock? remote]) {
    final now = _now();
    final maxPhysical = [
      now,
      _physical,
      if (remote != null) remote.physicalMillis,
    ].reduce((a, b) => a > b ? a : b);
    if (maxPhysical == _physical &&
        remote != null &&
        maxPhysical == remote.physicalMillis) {
      _logical = (_logical > remote.logical ? _logical : remote.logical) + 1;
    } else if (maxPhysical == _physical) {
      _logical++;
    } else if (remote != null && maxPhysical == remote.physicalMillis) {
      _logical = remote.logical + 1;
    } else {
      _logical = 0;
    }
    _physical = maxPhysical;
    return HybridLogicalClock(_physical, _logical, deviceId);
  }
}

/// Payload must already be authenticated ciphertext. Never put plaintext or
/// descriptive item names in a SyncOperation.
class SyncOperation {
  const SyncOperation({
    required this.operationId,
    required this.deviceId,
    required this.sequence,
    required this.itemId,
    required this.type,
    required this.baseRevisionId,
    required this.newRevisionId,
    required this.keyEpoch,
    required this.clock,
    required this.encryptedPayload,
    required this.schemaVersion,
  });

  final String operationId;
  final String deviceId;
  final int sequence;
  final String itemId;
  final SyncOperationType type;
  final String? baseRevisionId;
  final String newRevisionId;
  final int keyEpoch;
  final HybridLogicalClock clock;
  final Uint8List encryptedPayload;
  final int schemaVersion;

  // The full operation is serialized and authenticated by SyncOperationCodec.
  // Only operationId/deviceId/sequence may appear in the outer transport header.
}

class SyncConflict {
  const SyncConflict({
    required this.itemId,
    required this.localRevisionId,
    required this.remoteRevisionId,
    required this.kind,
  });
  final String itemId;
  final String? localRevisionId;
  final String remoteRevisionId;
  final SyncConflictKind kind;
}

class ProviderObject {
  const ProviderObject({
    required this.id,
    required this.name,
    required this.size,
    this.etag,
    this.modifiedAt,
  });
  final String id;
  final String name; // Must be opaque; no user-visible filename.
  final int size;
  final String? etag;
  final DateTime? modifiedAt;
}

class ProviderChangePage {
  const ProviderChangePage({
    required this.objects,
    this.nextCursor,
    this.hasMore = false,
  });
  final List<ProviderObject> objects;
  final String? nextCursor;
  final bool hasMore;
}

class SyncCheckpoint {
  const SyncCheckpoint({
    required this.epoch,
    required this.providerCursor,
    required this.highWaterMarks,
    required this.updatedAtUtc,
  });
  final int epoch;
  final String? providerCursor;
  final Map<String, int> highWaterMarks;
  final DateTime updatedAtUtc;
}

class SyncRunResult {
  const SyncRunResult({
    required this.uploaded,
    required this.downloaded,
    required this.conflicts,
    required this.checkpoint,
  });
  final int uploaded;
  final int downloaded;
  final List<SyncConflict> conflicts;
  final SyncCheckpoint checkpoint;
}
