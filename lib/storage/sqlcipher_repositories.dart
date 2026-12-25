import 'dart:convert';
import 'dart:typed_data';

import 'package:sqlite3/sqlite3.dart' as sqlite;

import '../documents/document_models.dart';
import '../documents/document_ports.dart';
import '../search/local_search.dart';
import '../sync/sync_models.dart';
import '../sync/sync_repository.dart';
import '../security/recovery_kit.dart';
import 'sqlcipher_vault_database.dart';

/// Shared SQLCipher connection. Repositories intentionally cannot outlive the
/// open database session; every operation fails after vault lock.
abstract base class SqlCipherRepository {
  SqlCipherRepository(this.database);
  final SqlCipherVaultDatabase database;
  sqlite.Database get db => database.connectionForRepositories;
}

final class SqlCipherDocumentRepository extends SqlCipherRepository
    implements EncryptedDocumentRepository {
  SqlCipherDocumentRepository(super.database);

  @override
  Future<void> insert(EncryptedDocumentManifest manifest) async {
    _validateManifest(manifest);
    db.execute('BEGIN IMMEDIATE');
    try {
      db.execute(
        '''INSERT INTO document_manifests
        (document_id,key_epoch,encrypted_metadata,current_version_id,created_at,updated_at,deleted_at)
        VALUES (?,?,?,?,?,?,?)''',
        [
          manifest.documentId,
          manifest.keyEpoch,
          manifest.encryptedMetadata,
          manifest.currentVersionId,
          manifest.createdAtUtc.toUtc().millisecondsSinceEpoch,
          manifest.updatedAtUtc.toUtc().millisecondsSinceEpoch,
          manifest.deletedAtUtc?.toUtc().millisecondsSinceEpoch,
        ],
      );
      for (final version in manifest.versions) {
        _insertVersion(manifest.documentId, version);
      }
      db.execute('COMMIT');
    } catch (_) {
      try {
        db.execute('ROLLBACK');
      } catch (_) {}
      rethrow;
    }
  }

  @override
  Future<EncryptedDocumentManifest?> get(String documentId) async {
    final rows = db.select(
      'SELECT * FROM document_manifests WHERE document_id=?',
      [documentId],
    );
    if (rows.isEmpty) return null;
    final row = rows.first;
    final versionRows = db.select(
      'SELECT * FROM document_versions WHERE document_id=? ORDER BY created_at, version_id',
      [documentId],
    );
    final versions = versionRows
        .map(
          (v) => EncryptedDocumentVersion(
            versionId: v['version_id'] as String,
            objectId: v['object_id'] as String,
            keyEpoch: v['key_epoch'] as int,
            encryptedVersionMetadata: Uint8List.fromList(
              v['encrypted_version_metadata'] as Uint8List,
            ),
            createdAtUtc: DateTime.fromMillisecondsSinceEpoch(
              v['created_at'] as int,
              isUtc: true,
            ),
          ),
        )
        .toList(growable: false);
    return EncryptedDocumentManifest(
      documentId: row['document_id'] as String,
      keyEpoch: row['key_epoch'] as int,
      encryptedMetadata: Uint8List.fromList(
        row['encrypted_metadata'] as Uint8List,
      ),
      versions: versions,
      currentVersionId: row['current_version_id'] as String,
      createdAtUtc: DateTime.fromMillisecondsSinceEpoch(
        row['created_at'] as int,
        isUtc: true,
      ),
      updatedAtUtc: DateTime.fromMillisecondsSinceEpoch(
        row['updated_at'] as int,
        isUtc: true,
      ),
      deletedAtUtc: row['deleted_at'] == null
          ? null
          : DateTime.fromMillisecondsSinceEpoch(
              row['deleted_at'] as int,
              isUtc: true,
            ),
    );
  }

  @override
  Future<void> appendVersion(EncryptedDocumentManifest manifest) async {
    _validateManifest(manifest);
    db.execute('BEGIN IMMEDIATE');
    try {
      final existing = db.select(
        'SELECT document_id FROM document_manifests WHERE document_id=?',
        [manifest.documentId],
      );
      if (existing.isEmpty) {
        throw StateError('Document manifest does not exist.');
      }
      for (final version in manifest.versions) {
        final found = db.select(
          'SELECT version_id FROM document_versions WHERE version_id=?',
          [version.versionId],
        );
        if (found.isEmpty) _insertVersion(manifest.documentId, version);
      }
      db.execute(
        '''UPDATE document_manifests SET key_epoch=?, current_version_id=?, updated_at=?
        WHERE document_id=?''',
        [
          manifest.keyEpoch,
          manifest.currentVersionId,
          manifest.updatedAtUtc.toUtc().millisecondsSinceEpoch,
          manifest.documentId,
        ],
      );
      db.execute('COMMIT');
    } catch (_) {
      try {
        db.execute('ROLLBACK');
      } catch (_) {}
      rethrow;
    }
  }

  void _insertVersion(String documentId, EncryptedDocumentVersion version) {
    db.execute(
      '''INSERT INTO document_versions
      (version_id,document_id,object_id,key_epoch,encrypted_version_metadata,created_at)
      VALUES (?,?,?,?,?,?)''',
      [
        version.versionId,
        documentId,
        version.objectId,
        version.keyEpoch,
        version.encryptedVersionMetadata,
        version.createdAtUtc.toUtc().millisecondsSinceEpoch,
      ],
    );
  }

  @override
  Future<void> selectCurrentVersion({
    required String documentId,
    required String versionId,
    required DateTime updatedAtUtc,
  }) async {
    db.execute(
      '''UPDATE document_manifests SET current_version_id=?, updated_at=?
      WHERE document_id=? AND EXISTS (SELECT 1 FROM document_versions WHERE document_id=? AND version_id=?)''',
      [
        versionId,
        updatedAtUtc.toUtc().millisecondsSinceEpoch,
        documentId,
        documentId,
        versionId,
      ],
    );
    if (db.select('SELECT changes() AS changed').first['changed'] != 1) {
      throw StateError('Document or version does not exist.');
    }
  }

  @override
  Future<void> markDeleted({
    required String documentId,
    required DateTime atUtc,
  }) async {
    db.execute(
      'UPDATE document_manifests SET deleted_at=?, updated_at=? WHERE document_id=?',
      [
        atUtc.toUtc().millisecondsSinceEpoch,
        atUtc.toUtc().millisecondsSinceEpoch,
        documentId,
      ],
    );
  }

  void _validateManifest(EncryptedDocumentManifest m) {
    if (m.documentId.isEmpty ||
        m.keyEpoch < 1 ||
        m.encryptedMetadata.isEmpty ||
        m.versions.isEmpty ||
        !m.versions.any((v) => v.versionId == m.currentVersionId)) {
      throw ArgumentError('Invalid encrypted document manifest.');
    }
    final ids = <String>{};
    for (final v in m.versions) {
      if (v.versionId.isEmpty ||
          v.objectId.isEmpty ||
          v.keyEpoch < 1 ||
          v.encryptedVersionMetadata.isEmpty ||
          !ids.add(v.versionId)) {
        throw ArgumentError('Invalid or duplicate document version.');
      }
    }
  }
}

final class SqlCipherLocalSearchIndex extends SqlCipherRepository
    implements LocalSearchIndex {
  SqlCipherLocalSearchIndex(super.database);

  @override
  Future<void> indexDocument({
    required String documentId,
    required String versionId,
    required String title,
    required String fileName,
    required List<String> tags,
    String? localOcrText,
  }) async {
    if (documentId.isEmpty || versionId.isEmpty) {
      throw ArgumentError('Opaque document and version IDs are required.');
    }
    db.execute('DELETE FROM document_search WHERE document_id=?', [documentId]);
    db.execute(
      '''INSERT INTO document_search
      (title,file_name,tags,ocr_text,document_id,version_id) VALUES (?,?,?,?,?,?)''',
      [
        title,
        fileName,
        tags.join(' '),
        localOcrText ?? '',
        documentId,
        versionId,
      ],
    );
  }

  @override
  Future<void> removeDocument(String documentId) async {
    db.execute('DELETE FROM document_search WHERE document_id=?', [documentId]);
  }

  @override
  Future<List<LocalSearchResult>> search(String query, {int limit = 50}) async {
    if (limit < 1 || limit > 100) throw ArgumentError.value(limit, 'limit');
    final terms = RegExp(r'[\p{L}\p{N}_-]+', unicode: true)
        .allMatches(query)
        .map((m) => m.group(0)!)
        .where((t) => t.isNotEmpty)
        .toList();
    if (terms.isEmpty) return const [];
    // Quote every term and combine with AND; raw FTS operators from user input
    // are never interpreted as query syntax.
    final expression = terms
        .map((t) => '"${t.replaceAll('"', '""')}"')
        .join(' AND ');
    final rows = db.select(
      '''SELECT document_id,version_id,bm25(document_search) AS rank
      FROM document_search WHERE document_search MATCH ? ORDER BY rank LIMIT ?''',
      [expression, limit],
    );
    return rows
        .map(
          (r) => LocalSearchResult(
            documentId: r['document_id'] as String,
            versionId: r['version_id'] as String,
          ),
        )
        .toList(growable: false);
  }

  @override
  Future<void> clear() async {
    db.execute('DELETE FROM document_search');
  }
}

final class SqlCipherSyncRepository extends SqlCipherRepository
    implements SyncRepository {
  SqlCipherSyncRepository(super.database, {this.materializeOperation});

  /// Must synchronously materialize an authenticated remote operation into
  /// domain tables using this same transaction/connection. Null disables sync.
  final void Function(SyncOperation operation, sqlite.Database database)?
  materializeOperation;

  @override
  Future<List<SyncOperation>> pendingOperations({int limit = 100}) async {
    if (limit < 1 || limit > 1000) throw ArgumentError.value(limit, 'limit');
    final rows = db.select(
      '''SELECT * FROM sync_operations o
      WHERE NOT EXISTS (SELECT 1 FROM sync_provider_objects p WHERE p.operation_id=o.operation_id)
      ORDER BY o.device_id, o.sequence LIMIT ?''',
      [limit],
    );
    return rows.map(_operationFromRow).toList(growable: false);
  }

  @override
  Future<void> markUploaded(String operationId, String providerObjectId) async {
    db.execute(
      'INSERT OR REPLACE INTO sync_provider_objects(operation_id,provider_object_id) VALUES (?,?)',
      [operationId, providerObjectId],
    );
  }

  @override
  Future<bool> hasApplied(String operationId) async {
    final rows = db.select(
      'SELECT applied FROM sync_operation_state WHERE operation_id=?',
      [operationId],
    );
    return rows.isNotEmpty && rows.first['applied'] == 1;
  }

  @override
  Future<void> recordRemoteOperation(SyncOperation operation) async {
    _insertOperation(operation, ignoreExisting: true);
    db.execute(
      'INSERT OR REPLACE INTO sync_operation_state(operation_id,applied) VALUES (?,1)',
      [operation.operationId],
    );
  }

  /// Appends a local immutable journal operation. Sequence uniqueness is
  /// enforced per device by the database constraint.
  Future<void> appendLocalOperation(SyncOperation operation) async {
    _insertOperation(operation, ignoreExisting: false);
    db.execute(
      'INSERT OR REPLACE INTO sync_operation_state(operation_id,applied) VALUES (?,1)',
      [operation.operationId],
    );
  }

  void _insertOperation(SyncOperation o, {required bool ignoreExisting}) {
    final prefix = ignoreExisting ? 'INSERT OR IGNORE' : 'INSERT';
    db.execute(
      '''$prefix INTO sync_operations
      (operation_id,device_id,sequence,item_id,operation_type,base_revision_id,new_revision_id,
       key_epoch,clock_json,encrypted_payload,schema_version)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
      [
        o.operationId,
        o.deviceId,
        o.sequence,
        o.itemId,
        o.type.index,
        o.baseRevisionId,
        o.newRevisionId,
        o.keyEpoch,
        jsonEncode(o.clock.toJson()),
        o.encryptedPayload,
        o.schemaVersion,
      ],
    );
  }

  SyncOperation _operationFromRow(sqlite.Row r) {
    final clock = HybridLogicalClock.fromJson(
      jsonDecode(r['clock_json'] as String) as Map<String, dynamic>,
    );
    final typeIndex = r['operation_type'] as int;
    if (typeIndex < 0 || typeIndex >= SyncOperationType.values.length) {
      throw const FormatException('Unknown sync operation type.');
    }
    return SyncOperation(
      operationId: r['operation_id'] as String,
      deviceId: r['device_id'] as String,
      sequence: r['sequence'] as int,
      itemId: r['item_id'] as String,
      type: SyncOperationType.values[typeIndex],
      baseRevisionId: r['base_revision_id'] as String?,
      newRevisionId: r['new_revision_id'] as String,
      keyEpoch: r['key_epoch'] as int,
      clock: clock,
      encryptedPayload: Uint8List.fromList(r['encrypted_payload'] as Uint8List),
      schemaVersion: r['schema_version'] as int,
    );
  }

  @override
  Future<String?> currentRevision(String itemId) async {
    final rows = db.select(
      'SELECT revision_id FROM vault_records WHERE id=? AND deleted_at IS NULL',
      [itemId],
    );
    if (rows.isNotEmpty) return rows.first['revision_id'] as String;
    final docs = db.select(
      'SELECT current_version_id FROM document_manifests WHERE document_id=? AND deleted_at IS NULL',
      [itemId],
    );
    return docs.isEmpty ? null : docs.first['current_version_id'] as String;
  }

  @override
  Future<void> applyOperation(SyncOperation operation) async {
    final materializer = materializeOperation;
    if (materializer == null) {
      throw StateError(
        'Sync is disabled: no domain operation materializer is configured.',
      );
    }
    db.execute('BEGIN IMMEDIATE');
    try {
      materializer(operation, db);
      _insertOperation(operation, ignoreExisting: true);
      db.execute(
        'INSERT OR REPLACE INTO sync_operation_state(operation_id,applied) VALUES (?,1)',
        [operation.operationId],
      );
      db.execute('COMMIT');
    } catch (_) {
      try {
        db.execute('ROLLBACK');
      } catch (_) {}
      rethrow;
    }
  }

  @override
  Future<void> recordConflict(SyncConflict conflict) async {
    db.execute(
      '''INSERT INTO sync_conflicts
      (item_id,local_revision_id,remote_revision_id,conflict_kind,created_at)
      VALUES (?,?,?,?,?)''',
      [
        conflict.itemId,
        conflict.localRevisionId,
        conflict.remoteRevisionId,
        conflict.kind.index,
        DateTime.now().toUtc().millisecondsSinceEpoch,
      ],
    );
  }

  @override
  Future<SyncCheckpoint?> loadCheckpoint() async {
    final rows = db.select('SELECT * FROM sync_checkpoint WHERE singleton=1');
    if (rows.isEmpty) return null;
    final r = rows.first;
    final raw =
        jsonDecode(r['high_water_json'] as String) as Map<String, dynamic>;
    return SyncCheckpoint(
      epoch: r['epoch'] as int,
      providerCursor: r['provider_cursor'] as String?,
      highWaterMarks: raw.map((k, v) => MapEntry(k, v as int)),
      updatedAtUtc: DateTime.fromMillisecondsSinceEpoch(
        r['updated_at'] as int,
        isUtc: true,
      ),
    );
  }

  @override
  Future<void> saveCheckpoint(SyncCheckpoint checkpoint) async {
    db.execute(
      '''INSERT OR REPLACE INTO sync_checkpoint
      (singleton,epoch,provider_cursor,high_water_json,updated_at) VALUES (1,?,?,?,?)''',
      [
        checkpoint.epoch,
        checkpoint.providerCursor,
        jsonEncode(checkpoint.highWaterMarks),
        checkpoint.updatedAtUtc.toUtc().millisecondsSinceEpoch,
      ],
    );
  }

  @override
  Future<String?> providerObjectIdForOperation(String operationId) async {
    final rows = db.select(
      'SELECT provider_object_id FROM sync_provider_objects WHERE operation_id=?',
      [operationId],
    );
    return rows.isEmpty ? null : rows.first['provider_object_id'] as String;
  }
}

/// Persists recovery-kit lifecycle metadata and an encrypted recovery envelope.
/// The recovery phrase/material itself is never accepted by this repository.
final class SqlCipherRecoveryRepository extends SqlCipherRepository {
  SqlCipherRecoveryRepository(super.database);

  Future<void> save(
    RecoveryKitRecord record, {
    Uint8List? encryptedEnvelope,
  }) async {
    if (record.kitId.isEmpty ||
        record.formatVersion < 1 ||
        record.keyEpoch < 1 ||
        record.verificationAttempts < 0 ||
        (encryptedEnvelope != null && encryptedEnvelope.isEmpty)) {
      throw ArgumentError('Invalid recovery-kit record.');
    }
    db.execute(
      '''INSERT OR REPLACE INTO recovery_kit_records
      (kit_id,format_version,key_epoch,created_at,status,verification_attempts,encrypted_envelope)
      VALUES (?,?,?,?,?,?,?)''',
      [
        record.kitId,
        record.formatVersion,
        record.keyEpoch,
        record.createdAt.toUtc().millisecondsSinceEpoch,
        record.status.index,
        record.verificationAttempts,
        encryptedEnvelope,
      ],
    );
  }

  Future<List<RecoveryKitRecord>> list() async {
    final rows = db.select(
      'SELECT * FROM recovery_kit_records ORDER BY created_at DESC',
    );
    return rows
        .map(
          (r) => RecoveryKitRecord(
            kitId: r['kit_id'] as String,
            formatVersion: r['format_version'] as int,
            keyEpoch: r['key_epoch'] as int,
            createdAt: DateTime.fromMillisecondsSinceEpoch(
              r['created_at'] as int,
              isUtc: true,
            ),
            status: RecoveryKitStatus.values[r['status'] as int],
            verificationAttempts: r['verification_attempts'] as int,
          ),
        )
        .toList(growable: false);
  }
}
