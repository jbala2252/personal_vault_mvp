import 'dart:async';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import '../domain/encrypted_record.dart';
import 'sqlcipher_vault_database.dart';
import 'vault_database.dart';

/// Owns a SQLCipher connection on a dedicated isolate. Only immutable,
/// serializable request/response values cross the isolate boundary.
class IsolatedSqlCipherVaultDatabase implements VaultDatabase {
  IsolatedSqlCipherVaultDatabase({required this.databaseFile});

  final File databaseFile;
  Isolate? _isolate;
  ReceivePort? _responses;
  SendPort? _commands;
  int _nextId = 0;
  final Map<int, Completer<Object?>> _pending = {};
  Future<void> _serial = Future<void>.value();
  bool _opened = false;
  bool _permanentlyClosed = false;

  Future<void> _ensureWorker() async {
    if (_permanentlyClosed) {
      throw StateError('Database worker is closed and cannot be reused.');
    }
    if (_commands != null) return;
    final ready = ReceivePort();
    _responses = ReceivePort();
    _responses!.listen((dynamic message) {
      if (message is! Map) {
        for (final pending in _pending.values) {
          if (!pending.isCompleted) {
            pending.completeError(
              StateError('Database worker terminated unexpectedly: $message'),
            );
          }
        }
        _pending.clear();
        return;
      }
      final id = message['id'];
      if (id is! int) return;
      final completer = _pending.remove(id);
      if (completer == null) return;
      if (message['ok'] == true) {
        completer.complete(message['result']);
      } else {
        completer.completeError(
          StateError(
            message['error']?.toString() ?? 'Database isolate failed.',
          ),
        );
      }
    });
    _isolate = await Isolate.spawn(
      _sqlCipherWorker,
      [ready.sendPort, _responses!.sendPort],
      errorsAreFatal: true,
      onError: _responses!.sendPort,
    );
    _commands = await ready.first as SendPort;
    ready.close();
  }

  Future<Object?> _call(
    String operation, [
    Map<String, Object?> args = const {},
  ]) async {
    await _ensureWorker();
    final previous = _serial;
    final gate = Completer<void>();
    _serial = gate.future;
    await previous;
    final id = ++_nextId;
    final completer = Completer<Object?>();
    _pending[id] = completer;
    try {
      _commands!.send({'id': id, 'op': operation, 'args': args});
      return await completer.future;
    } finally {
      gate.complete();
    }
  }

  @override
  Future<void> open({required List<int> databaseKey}) async {
    if (_opened) throw StateError('Vault database is already open.');
    if (databaseKey.length != 32) {
      throw ArgumentError('Database key must be 32 bytes.');
    }
    await _call('open', {
      'path': databaseFile.path,
      'key': List<int>.from(databaseKey),
    });
    _opened = true;
  }

  @override
  Future<void> insertRecord(EncryptedRecord record) async {
    await _call('insert', {'record': record.toJson()});
  }

  @override
  Future<EncryptedRecord?> getRecord(String id) async {
    final result = await _call('get', {'id': id});
    return result == null
        ? null
        : EncryptedRecord.fromJson(Map<String, Object?>.from(result as Map));
  }

  @override
  Future<List<EncryptedRecord>> listRecords({String? category}) async {
    final result = await _call('list', {'category': category});
    return (result as List)
        .map(
          (row) =>
              EncryptedRecord.fromJson(Map<String, Object?>.from(row as Map)),
        )
        .toList(growable: false);
  }

  @override
  Future<void> appendRevision(EncryptedRecord record) async {
    await _call('revision', {'record': record.toJson()});
  }

  @override
  Future<void> markDeleted(String id, DateTime deletedAtUtc) async {
    await _call('delete', {
      'id': id,
      'at': deletedAtUtc.toUtc().toIso8601String(),
    });
  }

  @override
  Future<void> checkpoint() async {
    await _call('checkpoint');
  }

  Future<Uint8List> exportEncryptedSnapshot() async {
    final result = await _call('exportSnapshot');
    if (result is! Uint8List) {
      throw StateError('Database worker returned an invalid snapshot.');
    }
    return Uint8List.fromList(result);
  }

  @override
  Future<void> closeAndPurge() async {
    if (_permanentlyClosed) return;
    if (_commands == null) {
      _permanentlyClosed = true;
      return;
    }
    try {
      await _call('close');
    } finally {
      _opened = false;
      _permanentlyClosed = true;
      await shutdown();
    }
  }

  /// Terminates the worker after its database connection has been closed.
  Future<void> shutdown() async {
    _permanentlyClosed = true;
    for (final pending in _pending.values) {
      if (!pending.isCompleted) {
        pending.completeError(StateError('Database worker shut down.'));
      }
    }
    _pending.clear();
    _responses?.close();
    _responses = null;
    _commands = null;
    _isolate?.kill(priority: Isolate.immediate);
    _isolate = null;
  }
}

void _sqlCipherWorker(List<SendPort> ports) {
  final ready = ports[0];
  final replies = ports[1];
  final inbox = ReceivePort();
  ready.send(inbox.sendPort);
  // The database instance is replaced on open because its path is immutable.
  SqlCipherVaultDatabase? active;
  inbox.listen((dynamic message) async {
    if (message is! Map) return;
    final id = message['id'] as int?;
    final op = message['op'] as String?;
    final args = Map<String, Object?>.from(message['args'] as Map? ?? const {});
    if (id == null || op == null) return;
    try {
      Object? result;
      switch (op) {
        case 'open':
          if (active != null) throw StateError('Worker database already open.');
          active = SqlCipherVaultDatabase(
            databaseFile: File(args['path'] as String),
          );
          final transferredKey = Uint8List.fromList(
            List<int>.from(args['key'] as List),
          );
          try {
            await active!.open(databaseKey: transferredKey);
            result = true;
          } finally {
            transferredKey.fillRange(0, transferredKey.length, 0);
            final messageKey = args['key'];
            if (messageKey is List) {
              try {
                messageKey.fillRange(0, messageKey.length, 0);
              } catch (_) {}
            }
          }
          break;
        case 'insert':
          await _requireDb(active).insertRecord(
            EncryptedRecord.fromJson(
              Map<String, Object?>.from(args['record'] as Map),
            ),
          );
          break;
        case 'get':
          final record = await _requireDb(
            active,
          ).getRecord(args['id'] as String);
          result = record?.toJson();
          break;
        case 'list':
          final records = await _requireDb(
            active,
          ).listRecords(category: args['category'] as String?);
          result = records.map((r) => r.toJson()).toList(growable: false);
          break;
        case 'revision':
          await _requireDb(active).appendRevision(
            EncryptedRecord.fromJson(
              Map<String, Object?>.from(args['record'] as Map),
            ),
          );
          break;
        case 'delete':
          await _requireDb(active).markDeleted(
            args['id'] as String,
            DateTime.parse(args['at'] as String),
          );
          break;
        case 'checkpoint':
          await _requireDb(active).checkpoint();
          break;
        case 'exportSnapshot':
          result = await _requireDb(active).exportEncryptedSnapshot();
          break;
        case 'close':
          await active?.closeAndPurge();
          active = null;
          break;
        default:
          throw UnsupportedError('Unknown database worker operation: $op');
      }
      replies.send({'id': id, 'ok': true, 'result': result});
    } catch (error) {
      replies.send({'id': id, 'ok': false, 'error': error.toString()});
    }
  });
}

SqlCipherVaultDatabase _requireDb(SqlCipherVaultDatabase? db) =>
    db ?? (throw StateError('Database worker is not open.'));
