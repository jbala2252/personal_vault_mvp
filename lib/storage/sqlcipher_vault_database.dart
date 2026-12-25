import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:sqlite3/sqlite3.dart' as sqlite;

import '../domain/encrypted_record.dart';
import 'vault_database.dart';

/// SQLCipher-backed SQLite database. The supplied key must be a random 32-byte
/// database key obtained from the vault key hierarchy, never a user password.
/// All descriptive/search text is stored only inside this encrypted database.
class SqlCipherVaultDatabase implements VaultDatabase {
  SqlCipherVaultDatabase({
    required this.databaseFile,
    this.busyTimeoutMs = 5000,
  });

  final File databaseFile;
  final int busyTimeoutMs;
  sqlite.Database? _db;
  Uint8List? _databaseKey;
  bool get isOpen => _db != null;

  sqlite.Database get connectionForRepositories => _connection;

  sqlite.Database get _connection {
    final value = _db;
    if (value == null) throw StateError('Vault database is closed.');
    return value;
  }

  @override
  Future<void> open({required List<int> databaseKey}) async {
    if (_db != null) throw StateError('Vault database is already open.');
    if (databaseKey.length != 32 || databaseKey.any((b) => b < 0 || b > 255)) {
      throw ArgumentError('SQLCipher database key must be exactly 32 bytes.');
    }
    await databaseFile.parent.create(recursive: true);
    await recoverInterruptedRestore(databaseFile: databaseFile);
    final key = Uint8List.fromList(databaseKey);
    sqlite.Database? candidate;
    try {
      candidate = sqlite.sqlite3.open(databaseFile.path);
      final hex = key.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      candidate.execute('PRAGMA key = "x\'$hex\'"');
      candidate.execute('PRAGMA cipher_memory_security = ON');
      candidate.execute('PRAGMA foreign_keys = ON');
      candidate.execute('PRAGMA busy_timeout = $busyTimeoutMs');
      candidate.execute('PRAGMA temp_store = MEMORY');
      candidate.execute('PRAGMA secure_delete = ON');
      candidate.execute('PRAGMA journal_mode = WAL');
      candidate.execute('PRAGMA synchronous = FULL');
      // Force key derivation and reject a silent fallback to stock SQLite.
      final cipherRows = candidate.select('PRAGMA cipher_version');
      if (cipherRows.isEmpty ||
          cipherRows.first.values.first == null ||
          !cipherRows.first.values.first.toString().trim().startsWith('4.')) {
        throw StateError(
          'SQLCipher 4 is unavailable; refusing to open an unencrypted or unsupported database.',
        );
      }
      candidate.select('SELECT count(*) FROM sqlite_master');
      final ftsProbe = candidate.select(
        "SELECT sqlite_compileoption_used('ENABLE_FTS5') AS enabled",
      );
      // Some SQLCipher builds expose FTS5 even when compileoption_used is not
      // reported. A real virtual-table probe is the authoritative check.
      candidate.execute(
        'CREATE VIRTUAL TABLE IF NOT EXISTS temp.__pv_fts_probe USING fts5(value)',
      );
      candidate.execute('DROP TABLE temp.__pv_fts_probe');
      _db = candidate;
      _databaseKey = key;
      await _migrate();
      // Keep the result referenced so static analyzers do not mistake this for
      // the only capability check; the virtual-table probe above is definitive.
      if (ftsProbe.isNotEmpty && ftsProbe.first['enabled'] == 0) {
        // FTS5 probe already succeeded; compileoption reporting is advisory.
      }
    } catch (_) {
      _db = null;
      _databaseKey = null;
      candidate?.close();
      key.fillRange(0, key.length, 0);
      rethrow;
    }
  }

  Future<void> _migrate() async {
    final db = _connection;
    final version = db.select('PRAGMA user_version').first.values.first as int;
    if (version > 1) {
      throw StateError('Database schema is newer than this application.');
    }
    if (version == 0) {
      _transaction(() {
        db.execute('''CREATE TABLE vault_records (
          id TEXT PRIMARY KEY NOT NULL,
          category TEXT NOT NULL,
          schema_version INTEGER NOT NULL,
          key_epoch INTEGER NOT NULL,
          revision_id TEXT NOT NULL,
          nonce BLOB NOT NULL,
          ciphertext BLOB NOT NULL,
          auth_tag BLOB NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          deleted_at INTEGER
        )''');
        db.execute('''CREATE TABLE record_revisions (
          revision_id TEXT PRIMARY KEY NOT NULL,
          record_id TEXT NOT NULL,
          category TEXT NOT NULL,
          schema_version INTEGER NOT NULL,
          key_epoch INTEGER NOT NULL,
          nonce BLOB NOT NULL,
          ciphertext BLOB NOT NULL,
          auth_tag BLOB NOT NULL,
          created_at INTEGER NOT NULL,
          FOREIGN KEY(record_id) REFERENCES vault_records(id)
        )''');
        db.execute(
          'CREATE INDEX idx_records_category_updated ON vault_records(category, updated_at)',
        );
        db.execute('''CREATE TABLE document_manifests (
          document_id TEXT PRIMARY KEY NOT NULL,
          key_epoch INTEGER NOT NULL,
          encrypted_metadata BLOB NOT NULL,
          current_version_id TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          deleted_at INTEGER
        )''');
        db.execute('''CREATE TABLE document_versions (
          version_id TEXT PRIMARY KEY NOT NULL,
          document_id TEXT NOT NULL,
          object_id TEXT NOT NULL UNIQUE,
          key_epoch INTEGER NOT NULL,
          encrypted_version_metadata BLOB NOT NULL,
          created_at INTEGER NOT NULL,
          FOREIGN KEY(document_id) REFERENCES document_manifests(document_id)
        )''');
        db.execute(
          'CREATE INDEX idx_document_versions_document ON document_versions(document_id, created_at)',
        );
        db.execute('''CREATE VIRTUAL TABLE document_search USING fts5(
          title, file_name, tags, ocr_text,
          document_id UNINDEXED, version_id UNINDEXED,
          tokenize='unicode61 remove_diacritics 2'
        )''');
        db.execute('''CREATE TABLE recovery_kit_records (
          kit_id TEXT PRIMARY KEY NOT NULL,
          format_version INTEGER NOT NULL,
          key_epoch INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          status INTEGER NOT NULL,
          verification_attempts INTEGER NOT NULL,
          encrypted_envelope BLOB
        )''');
        db.execute('''CREATE TABLE sync_operations (
          operation_id TEXT PRIMARY KEY NOT NULL,
          device_id TEXT NOT NULL,
          sequence INTEGER NOT NULL,
          item_id TEXT NOT NULL,
          operation_type INTEGER NOT NULL,
          base_revision_id TEXT,
          new_revision_id TEXT NOT NULL,
          key_epoch INTEGER NOT NULL,
          clock_json TEXT NOT NULL,
          encrypted_payload BLOB NOT NULL,
          schema_version INTEGER NOT NULL,
          UNIQUE(device_id, sequence)
        )''');
        db.execute(
          'CREATE INDEX idx_sync_pending ON sync_operations(device_id, sequence)',
        );
        db.execute('''CREATE TABLE sync_operation_state (
          operation_id TEXT PRIMARY KEY NOT NULL,
          applied INTEGER NOT NULL DEFAULT 0,
          FOREIGN KEY(operation_id) REFERENCES sync_operations(operation_id)
        )''');
        db.execute('''CREATE TABLE sync_conflicts (
          conflict_id INTEGER PRIMARY KEY AUTOINCREMENT,
          item_id TEXT NOT NULL,
          local_revision_id TEXT,
          remote_revision_id TEXT NOT NULL,
          conflict_kind INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        )''');
        db.execute('''CREATE TABLE sync_checkpoint (
          singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
          epoch INTEGER NOT NULL,
          provider_cursor TEXT,
          high_water_json TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        )''');
        db.execute('''CREATE TABLE sync_provider_objects (
          operation_id TEXT PRIMARY KEY NOT NULL,
          provider_object_id TEXT NOT NULL
        )''');
        db.execute('PRAGMA user_version = 1');
      });
    }
  }

  void _transaction(void Function() body) {
    final db = _connection;
    db.execute('BEGIN IMMEDIATE');
    try {
      body();
      db.execute('COMMIT');
    } catch (_) {
      try {
        db.execute('ROLLBACK');
      } catch (_) {}
      rethrow;
    }
  }

  @override
  Future<void> insertRecord(EncryptedRecord record) async {
    _validateRecord(record);
    _transaction(() {
      _connection.execute('''INSERT INTO vault_records
        (id, category, schema_version, key_epoch, revision_id, nonce, ciphertext, auth_tag, created_at, updated_at, deleted_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''', _recordValues(record));
      _insertRevision(record);
    });
  }

  @override
  Future<EncryptedRecord?> getRecord(String id) async {
    final rows = _connection.select(
      'SELECT * FROM vault_records WHERE id = ?',
      [id],
    );
    return rows.isEmpty ? null : _recordFromRow(rows.first);
  }

  @override
  Future<List<EncryptedRecord>> listRecords({String? category}) async {
    final rows = category == null
        ? _connection.select(
            'SELECT * FROM vault_records WHERE deleted_at IS NULL ORDER BY updated_at DESC',
          )
        : _connection.select(
            'SELECT * FROM vault_records WHERE deleted_at IS NULL AND category = ? ORDER BY updated_at DESC',
            [category],
          );
    return rows.map(_recordFromRow).toList(growable: false);
  }

  @override
  Future<void> appendRevision(EncryptedRecord record) async {
    _validateRecord(record);
    _transaction(() {
      _insertRevision(record);
      final changed = _connection.select(
        '''SELECT id FROM vault_records WHERE id = ? AND updated_at <= ?''',
        [record.id, record.updatedAtUtc.toUtc().millisecondsSinceEpoch],
      );
      if (changed.isEmpty) {
        throw StateError(
          'Record missing or revision timestamp moved backwards.',
        );
      }
      _connection.execute(
        '''UPDATE vault_records SET category=?, schema_version=?, key_epoch=?, revision_id=?, nonce=?, ciphertext=?, auth_tag=?, updated_at=?, deleted_at=? WHERE id=?''',
        [
          record.category,
          record.schemaVersion,
          record.keyEpoch,
          record.revisionId,
          Uint8List.fromList(record.nonce),
          Uint8List.fromList(record.ciphertext),
          Uint8List.fromList(record.authTag),
          record.updatedAtUtc.toUtc().millisecondsSinceEpoch,
          record.deletedAtUtc?.toUtc().millisecondsSinceEpoch,
          record.id,
        ],
      );
    });
  }

  void _insertRevision(EncryptedRecord r) {
    _connection.execute(
      '''INSERT INTO record_revisions
      (revision_id, record_id, category, schema_version, key_epoch, nonce, ciphertext, auth_tag, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
      [
        r.revisionId,
        r.id,
        r.category,
        r.schemaVersion,
        r.keyEpoch,
        Uint8List.fromList(r.nonce),
        Uint8List.fromList(r.ciphertext),
        Uint8List.fromList(r.authTag),
        r.updatedAtUtc.toUtc().millisecondsSinceEpoch,
      ],
    );
  }

  List<Object?> _recordValues(EncryptedRecord r) => [
    r.id,
    r.category,
    r.schemaVersion,
    r.keyEpoch,
    r.revisionId,
    Uint8List.fromList(r.nonce),
    Uint8List.fromList(r.ciphertext),
    Uint8List.fromList(r.authTag),
    r.createdAtUtc.toUtc().millisecondsSinceEpoch,
    r.updatedAtUtc.toUtc().millisecondsSinceEpoch,
    r.deletedAtUtc?.toUtc().millisecondsSinceEpoch,
  ];

  EncryptedRecord _recordFromRow(sqlite.Row r) => EncryptedRecord(
    id: r['id'] as String,
    category: r['category'] as String,
    schemaVersion: r['schema_version'] as int,
    keyEpoch: r['key_epoch'] as int,
    revisionId: r['revision_id'] as String,
    nonce: List<int>.from(r['nonce'] as Uint8List),
    ciphertext: List<int>.from(r['ciphertext'] as Uint8List),
    authTag: List<int>.from(r['auth_tag'] as Uint8List),
    createdAtUtc: DateTime.fromMillisecondsSinceEpoch(
      r['created_at'] as int,
      isUtc: true,
    ),
    updatedAtUtc: DateTime.fromMillisecondsSinceEpoch(
      r['updated_at'] as int,
      isUtc: true,
    ),
    deletedAtUtc: r['deleted_at'] == null
        ? null
        : DateTime.fromMillisecondsSinceEpoch(
            r['deleted_at'] as int,
            isUtc: true,
          ),
  );

  void _validateRecord(EncryptedRecord r) {
    if (r.id.isEmpty ||
        r.category.isEmpty ||
        r.revisionId.isEmpty ||
        r.schemaVersion < 1 ||
        r.keyEpoch < 1 ||
        r.nonce.length != 12 ||
        r.authTag.length != 16 ||
        r.ciphertext.isEmpty) {
      throw ArgumentError('Invalid encrypted record.');
    }
  }

  @override
  Future<void> markDeleted(String id, DateTime deletedAtUtc) async {
    _connection.execute(
      'UPDATE vault_records SET deleted_at=?, updated_at=? WHERE id=?',
      [
        deletedAtUtc.toUtc().millisecondsSinceEpoch,
        deletedAtUtc.toUtc().millisecondsSinceEpoch,
        id,
      ],
    );
  }

  @override
  Future<void> checkpoint() async {
    _connection.execute('PRAGMA wal_checkpoint(TRUNCATE)');
    _connection.execute('PRAGMA optimize');
  }

  /// Creates a consistent encrypted SQLCipher snapshot via VACUUM INTO.
  /// The temporary file remains encrypted and is deleted after bytes are read.
  Future<Uint8List> exportEncryptedSnapshot() async {
    final db = _connection;
    final suffix = List<int>.generate(
      16,
      (_) => Random.secure().nextInt(256),
    ).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    final target = File('${databaseFile.path}.$suffix.snapshot');
    try {
      db.execute('VACUUM INTO ?', [target.path]);
      final snapshotLength = await target.length();
      if (snapshotLength < 1 || snapshotLength > 128 * 1024 * 1024) {
        throw StateError(
          'SQLCipher snapshot exceeds the 128 MiB backup envelope limit.',
        );
      }
      final snapshot = await target.readAsBytes();
      _verifyEncryptedDatabaseFile(target, _databaseKey!);
      return Uint8List.fromList(snapshot);
    } finally {
      if (await target.exists()) await target.delete();
    }
  }

  void _verifyEncryptedDatabaseFile(File file, Uint8List key) {
    final probe = sqlite.sqlite3.open(file.path);
    try {
      final hex = key.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      probe.execute('PRAGMA key = "x\'$hex\'"');
      final cipher = probe.select('PRAGMA cipher_version');
      if (cipher.isEmpty ||
          cipher.first.values.first == null ||
          !cipher.first.values.first.toString().trim().startsWith('4.')) {
        throw StateError('Snapshot is not SQLCipher 4 encrypted.');
      }
      probe.select('SELECT count(*) FROM sqlite_master');
      probe.execute(
        'CREATE VIRTUAL TABLE temp.__pv_fts_restore_probe USING fts5(value)',
      );
      probe.execute('DROP TABLE temp.__pv_fts_restore_probe');
      final integrity = probe.select('PRAGMA integrity_check');
      if (integrity.isEmpty || integrity.first.values.first != 'ok') {
        throw StateError('Encrypted snapshot integrity check failed.');
      }
    } finally {
      probe.close();
    }
  }

  /// Repairs a restore interrupted by process termination. The marker is
  /// written before renames; the previous database is retained until the new
  /// snapshot has reached the target path.
  static Future<void> recoverInterruptedRestore({
    required File databaseFile,
  }) async {
    final marker = File('${databaseFile.path}.restore-pending');
    if (!await marker.exists()) return;
    final suffix = (await marker.readAsString()).trim();
    if (!RegExp(r'^[a-f0-9]{32}$').hasMatch(suffix)) {
      throw StateError(
        'Restore recovery marker is malformed; refusing to open the vault database.',
      );
    }
    final staged = File('${databaseFile.path}.$suffix.restore');
    final previous = File('${databaseFile.path}.$suffix.previous');
    final targetExists = await databaseFile.exists();
    final previousExists = await previous.exists();
    final stagedExists = await staged.exists();

    if (targetExists) {
      // If both target and previous exist, the staged database was installed;
      // keep it. If previous is absent, the old target was never moved.
      if (previousExists) await previous.delete();
      if (stagedExists) await staged.delete();
    } else if (previousExists) {
      await previous.rename(
        databaseFile.path,
      ); // Roll back to the old database.
      if (stagedExists) await staged.delete();
    } else if (stagedExists) {
      // First restore into a new vault with no prior database.
      await staged.rename(databaseFile.path);
    } else {
      throw StateError(
        'Restore was interrupted and no recoverable database file remains.',
      );
    }
    await marker.delete();
  }

  /// Runs snapshot verification and replacement away from the Flutter UI
  /// isolate. Copies are explicitly overwritten when the worker completes.
  static Future<void> restoreEncryptedSnapshotInIsolate({
    required File databaseFile,
    required List<int> databaseKey,
    required Uint8List snapshot,
  }) async {
    final path = databaseFile.path;
    final keyCopy = Uint8List.fromList(databaseKey);
    final snapshotCopy = Uint8List.fromList(snapshot);
    try {
      await Isolate.run<void>(() async {
        try {
          await restoreEncryptedSnapshot(
            databaseFile: File(path),
            databaseKey: keyCopy,
            snapshot: snapshotCopy,
          );
        } finally {
          keyCopy.fillRange(0, keyCopy.length, 0);
          snapshotCopy.fillRange(0, snapshotCopy.length, 0);
        }
      });
    } finally {
      keyCopy.fillRange(0, keyCopy.length, 0);
      snapshotCopy.fillRange(0, snapshotCopy.length, 0);
    }
  }

  /// Replaces a CLOSED database with an encrypted snapshot. The snapshot is
  /// validated with the supplied key before the current file is moved aside.
  static Future<void> restoreEncryptedSnapshot({
    required File databaseFile,
    required List<int> databaseKey,
    required Uint8List snapshot,
  }) async {
    if (databaseKey.length != 32 ||
        snapshot.isEmpty ||
        snapshot.length > 512 * 1024 * 1024) {
      throw ArgumentError('Invalid database key or snapshot dimensions.');
    }
    await databaseFile.parent.create(recursive: true);
    await recoverInterruptedRestore(databaseFile: databaseFile);
    final key = Uint8List.fromList(databaseKey);
    final suffix = List<int>.generate(
      16,
      (_) => Random.secure().nextInt(256),
    ).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    final staged = File('${databaseFile.path}.$suffix.restore');
    final previous = File('${databaseFile.path}.$suffix.previous');
    final marker = File('${databaseFile.path}.restore-pending');
    try {
      await staged.writeAsBytes(snapshot, flush: true);
      final probe = sqlite.sqlite3.open(staged.path);
      try {
        final hex = key.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
        probe.execute('PRAGMA key = "x\'$hex\'"');
        final cipher = probe.select('PRAGMA cipher_version');
        if (cipher.isEmpty ||
            cipher.first.values.first == null ||
            !cipher.first.values.first.toString().trim().startsWith('4.')) {
          throw StateError('Snapshot is not SQLCipher 4.');
        }
        probe.select('SELECT count(*) FROM sqlite_master');
        probe.execute(
          'CREATE VIRTUAL TABLE temp.__pv_fts_restore_probe USING fts5(value)',
        );
        probe.execute('DROP TABLE temp.__pv_fts_restore_probe');
        final integrity = probe.select('PRAGMA integrity_check');
        if (integrity.isEmpty || integrity.first.values.first != 'ok') {
          throw StateError('Snapshot is corrupt.');
        }
      } finally {
        probe.close();
      }

      await marker.writeAsString(suffix, flush: true);
      if (await databaseFile.exists()) await databaseFile.rename(previous.path);
      await staged.rename(databaseFile.path);
      if (await previous.exists()) await previous.delete();
      await marker.delete();
    } catch (_) {
      // Best-effort immediate rollback. If the process dies here, the marker
      // drives the same recovery logic on the next database open.
      if (await previous.exists() && !await databaseFile.exists()) {
        await previous.rename(databaseFile.path);
      }
      if (await databaseFile.exists() && await marker.exists()) {
        await marker.delete();
      }
      rethrow;
    } finally {
      key.fillRange(0, key.length, 0);
      if (await staged.exists() && !await marker.exists()) {
        await staged.delete();
      }
      if (await previous.exists() &&
          await databaseFile.exists() &&
          !await marker.exists()) {
        await previous.delete();
      }
    }
  }

  @override
  Future<void> closeAndPurge() async {
    final db = _db;
    _db = null;
    try {
      if (db != null) {
        try {
          db.execute('PRAGMA wal_checkpoint(TRUNCATE)');
        } catch (_) {}
        db.close();
      }
    } finally {
      _databaseKey?.fillRange(0, _databaseKey!.length, 0);
      _databaseKey = null;
      // Remove stale WAL/SHM sidecars only after the connection is closed.
      for (final suffix in ['-wal', '-shm']) {
        final sidecar = File('${databaseFile.path}$suffix');
        if (await sidecar.exists()) await sidecar.delete();
      }
    }
  }
}

/// Readiness is set only for the adapter that performs runtime cipher and FTS5
/// probes. Packaging still requires per-target release builds and audit.
