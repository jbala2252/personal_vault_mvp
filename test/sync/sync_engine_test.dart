import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:personal_vault/sync/cloud_storage_provider.dart';
import 'package:personal_vault/sync/sync_engine.dart';
import 'package:personal_vault/sync/sync_models.dart';
import 'package:personal_vault/sync/sync_repository.dart';

class FakeProvider implements CloudStorageProvider {
  final uploaded = <String>[];
  @override
  String get providerId => 'fake';
  @override
  ProviderCapabilities get capabilities => const ProviderCapabilities(
    resumableUpload: false,
    conditionalWrite: false,
    changeFeed: true,
    appScopedStorage: true,
    maxObjectBytes: 1024 * 1024,
  );
  @override
  Future<ProviderAccountInfo> connect() async => const ProviderAccountInfo(
    providerId: 'fake',
    accountLabel: 'synthetic',
    appScopedStorage: true,
    maxObjectBytes: 1024 * 1024,
  );
  @override
  Future<void> disconnect() async {}
  @override
  Future<ProviderObject> upload({
    required String objectName,
    required Stream<Uint8List> ciphertext,
    required Map<String, String> metadata,
    String? ifMatchEtag,
  }) async {
    expect(metadata.keys, isNot(contains('filename')));
    await ciphertext.drain<void>();
    uploaded.add(objectName);
    return ProviderObject(
      id: 'remote-${uploaded.length}',
      name: objectName,
      size: 1,
    );
  }

  @override
  Future<Stream<Uint8List>> download(String remoteObjectId) async =>
      const Stream.empty();
  @override
  Future<ProviderChangePage> list({String? continuationToken}) async =>
      const ProviderChangePage(objects: []);
  @override
  Future<ProviderObject?> getMetadata(String remoteObjectId) async => null;
  @override
  Future<void> delete(String remoteObjectId, {String? ifMatchEtag}) async {}
  @override
  Future<ProviderChangePage> getChanges({String? cursor}) async =>
      const ProviderChangePage(objects: []);
}

class FakeRepo implements SyncRepository {
  final ops = <SyncOperation>[];
  SyncCheckpoint? checkpoint;
  final uploaded = <String>{};
  @override
  Future<List<SyncOperation>> pendingOperations({int limit = 100}) async =>
      ops.where((o) => !uploaded.contains(o.operationId)).take(limit).toList();
  @override
  Future<void> markUploaded(String operationId, String providerObjectId) async {
    uploaded.add(operationId);
  }

  @override
  Future<bool> hasApplied(String operationId) async => false;
  @override
  Future<void> recordRemoteOperation(SyncOperation operation) async {}
  @override
  Future<String?> currentRevision(String itemId) async => null;
  @override
  Future<void> applyOperation(SyncOperation operation) async {}
  @override
  Future<void> recordConflict(SyncConflict conflict) async {}
  @override
  Future<SyncCheckpoint?> loadCheckpoint() async => checkpoint;
  @override
  Future<void> saveCheckpoint(SyncCheckpoint value) async {
    checkpoint = value;
  }

  @override
  Future<String?> providerObjectIdForOperation(String operationId) async =>
      null;
}

class FakeCodec implements SyncOperationCodec {
  @override
  Future<Uint8List> encodeAndAuthenticate(SyncOperation operation) async =>
      Uint8List.fromList([1, 2, 3]);
  @override
  Future<SyncOperation> decodeAndVerify(List<int> ciphertext) =>
      throw UnimplementedError();
}

class FakeIds implements SyncIdGenerator {
  @override
  String nextId() => 'id';
}

void main() {
  test(
    'publishes immutable per-device journal object and advances checkpoint',
    () async {
      final repo = FakeRepo();
      repo.ops.add(
        SyncOperation(
          operationId: 'op_1',
          deviceId: 'device_1',
          sequence: 1,
          itemId: 'item_1',
          type: SyncOperationType.upsert,
          baseRevisionId: null,
          newRevisionId: 'rev_1',
          keyEpoch: 1,
          clock: const HybridLogicalClock(1, 0, 'device_1'),
          encryptedPayload: Uint8List.fromList([9]),
          schemaVersion: 1,
        ),
      );
      final provider = FakeProvider();
      final engine = SyncEngine(
        deviceId: 'device_1',
        provider: provider,
        repository: repo,
        codec: FakeCodec(),
        ids: FakeIds(),
        nowUtc: () => DateTime.utc(2026),
      );
      final result = await engine.synchronize();
      expect(result.uploaded, 1);
      expect(provider.uploaded.single, startsWith('journals/device_1/'));
      expect(repo.checkpoint?.epoch, 1);
    },
  );

  test('refuses to publish another device journal partition', () async {
    final repo = FakeRepo();
    repo.ops.add(
      SyncOperation(
        operationId: 'op_1',
        deviceId: 'other',
        sequence: 1,
        itemId: 'item_1',
        type: SyncOperationType.upsert,
        baseRevisionId: null,
        newRevisionId: 'rev_1',
        keyEpoch: 1,
        clock: const HybridLogicalClock(1, 0, 'other'),
        encryptedPayload: Uint8List(0),
        schemaVersion: 1,
      ),
    );
    final engine = SyncEngine(
      deviceId: 'device_1',
      provider: FakeProvider(),
      repository: repo,
      codec: FakeCodec(),
      ids: FakeIds(),
      nowUtc: () => DateTime.utc(2026),
    );
    await expectLater(engine.synchronize(), throwsStateError);
  });
}
