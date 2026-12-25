import 'dart:typed_data';
import 'cloud_storage_provider.dart';
import 'sync_models.dart';
import 'sync_repository.dart';

/// Conservative sync engine: immutable per-operation objects, no shared
/// mutable journal file, idempotent operation IDs, and conflict preservation.
/// It never resolves concurrent edits by silently choosing a winner.
class SyncEngine {
  SyncEngine({
    required this.deviceId,
    required this.provider,
    required this.repository,
    required this.codec,
    required this.ids,
    required this.nowUtc,
  });
  final String deviceId;
  final CloudStorageProvider provider;
  final SyncRepository repository;
  final SyncOperationCodec codec;
  final SyncIdGenerator ids;
  final DateTime Function() nowUtc;

  Future<SyncRunResult> synchronize({int pageSize = 100}) async {
    if (pageSize < 1 || pageSize > 1000) {
      throw ArgumentError.value(pageSize, 'pageSize');
    }
    final prior = await repository.loadCheckpoint();
    var uploaded = 0;
    var downloaded = 0;
    final conflicts = <SyncConflict>[];

    // Upload immutable journal entries first. Each object is uniquely named.
    final pending = await repository.pendingOperations(limit: pageSize);
    for (final operation in pending) {
      if (operation.deviceId != deviceId) {
        throw StateError(
          'A device may publish only its own journal partition.',
        );
      }
      final name =
          'journals/${_safeSegment(deviceId)}/${operation.sequence.toString().padLeft(20, '0')}-${_safeSegment(operation.operationId)}.enc';
      final bytes = await codec.encodeAndAuthenticate(operation);
      await provider.upload(
        objectName: name,
        ciphertext: Stream<Uint8List>.value(bytes),
        metadata: const {
          'content-type': 'application/octet-stream',
          'format': 'pv-sync-op-v1',
        },
      );
      await repository.markUploaded(operation.operationId, name);
      uploaded++;
    }

    // Change feeds are hints. A complete paged listing/reconciliation is still
    // required periodically by the scheduler/caller.
    var cursor = prior?.providerCursor;
    var hasMore = true;
    final highWater = Map<String, int>.from(prior?.highWaterMarks ?? const {});
    while (hasMore) {
      final page = await provider.getChanges(cursor: cursor);
      for (final remote in page.objects) {
        if (!_isJournalObject(remote.name)) continue;
        final stream = await provider.download(remote.id);
        final data = await _readBounded(
          stream,
          provider.capabilities.maxObjectBytes,
        );
        final operation = await codec.decodeAndVerify(data);
        if (operation.deviceId == deviceId &&
            operation.sequence > (highWater[deviceId] ?? 0)) {
          // Own-device upload may be echoed by provider; mark it, do not reapply.
          highWater[deviceId] = operation.sequence;
          continue;
        }
        if (await repository.hasApplied(operation.operationId)) continue;
        final current = await repository.currentRevision(operation.itemId);
        if (operation.type == SyncOperationType.delete &&
            current != operation.baseRevisionId) {
          final conflict = SyncConflict(
            itemId: operation.itemId,
            localRevisionId: current,
            remoteRevisionId: operation.newRevisionId,
            kind: SyncConflictKind.tombstoneConflict,
          );
          await repository.recordConflict(conflict);
          conflicts.add(conflict);
        } else if (current != operation.baseRevisionId &&
            current != operation.newRevisionId) {
          final conflict = SyncConflict(
            itemId: operation.itemId,
            localRevisionId: current,
            remoteRevisionId: operation.newRevisionId,
            kind: current == null
                ? SyncConflictKind.missingBaseRevision
                : SyncConflictKind.concurrentRevision,
          );
          await repository.recordConflict(conflict);
          conflicts.add(conflict);
        } else {
          await repository.applyOperation(operation);
        }
        await repository.recordRemoteOperation(operation);
        final old = highWater[operation.deviceId] ?? 0;
        if (operation.sequence > old) {
          highWater[operation.deviceId] = operation.sequence;
        }
        downloaded++;
      }
      cursor = page.nextCursor ?? cursor;
      hasMore = page.hasMore;
      if (hasMore && page.nextCursor == null) {
        throw StateError(
          'Provider indicated more changes without a continuation cursor.',
        );
      }
    }

    // Cursor is committed only after every object in the returned pages was
    // downloaded, authenticated and processed. A failed run leaves old cursor.
    final checkpoint = SyncCheckpoint(
      epoch: (prior?.epoch ?? 0) + 1,
      providerCursor: cursor,
      highWaterMarks: highWater,
      updatedAtUtc: nowUtc().toUtc(),
    );
    await repository.saveCheckpoint(checkpoint);
    return SyncRunResult(
      uploaded: uploaded,
      downloaded: downloaded,
      conflicts: List.unmodifiable(conflicts),
      checkpoint: checkpoint,
    );
  }

  bool _isJournalObject(String name) =>
      name.startsWith('journals/') && name.endsWith('.enc');
  String _safeSegment(String value) {
    if (value.isEmpty || !RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(value)) {
      throw ArgumentError('Unsafe opaque identifier.');
    }
    return value;
  }

  Future<Uint8List> _readBounded(Stream<Uint8List> stream, int maxBytes) async {
    if (maxBytes <= 0) {
      throw StateError('Provider must declare a positive object-size limit.');
    }
    final builder = BytesBuilder(copy: false);
    var total = 0;
    await for (final chunk in stream) {
      total += chunk.length;
      if (total > maxBytes) {
        throw StateError('Remote sync object exceeds provider size limit.');
      }
      builder.add(chunk);
    }
    return builder.takeBytes();
  }
}
