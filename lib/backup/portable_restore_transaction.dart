import 'dart:convert';
import 'dart:io';

/// Crash-recoverable replacement of the app's real vault paths. A durable
/// journal is written before any active path changes. Startup recovery always
/// rolls an incomplete transaction back to the previous complete vault.
class PortableRestoreTransaction {
  PortableRestoreTransaction({required this.supportDirectory});

  final Directory supportDirectory;
  static const _journalName = '.pv-restore-transaction.json';
  static const _rollbackName = '.pv-restore-rollback';

  Future<void> recoverIfNeeded() async {
    final journal = File(
      '${supportDirectory.path}${Platform.pathSeparator}$_journalName',
    );
    if (!await journal.exists()) {
      final staleRollback = Directory(
        '${supportDirectory.path}${Platform.pathSeparator}$_rollbackName',
      );
      if (await staleRollback.exists()) {
        await staleRollback.delete(recursive: true);
      }
      return;
    }

    final decoded = jsonDecode(await journal.readAsString());
    if (decoded is! Map ||
        decoded['version'] != 1 ||
        decoded['targets'] is! List) {
      throw const FormatException(
        'Restore recovery journal is invalid; refusing to modify vault files.',
      );
    }

    final rollback = Directory(
      '${supportDirectory.path}${Platform.pathSeparator}$_rollbackName',
    );
    for (final raw in decoded['targets'] as List) {
      if (raw is! Map ||
          raw['name'] is! String ||
          raw['existed'] is! bool) {
        throw const FormatException(
          'Restore recovery journal entry is invalid.',
        );
      }
      final name = raw['name'] as String;
      if (!{
        'personal-vault.pvault',
        'personal-vault.db',
        'documents',
      }.contains(name)) {
        throw const FormatException(
          'Restore recovery journal contains an unsafe path.',
        );
      }

      final active = _child(supportDirectory, name);
      final backup = _child(rollback, name);
      if (raw['existed'] == true) {
        if (!await _exists(backup)) {
          throw StateError(
            'Restore rollback data is missing for $name; vault was left untouched.',
          );
        }
        await _delete(active);
        await _copyEntity(backup, active);
      } else {
        await _delete(active);
      }
    }

    await _delete(rollback);
    await journal.delete();
  }

  Future<void> activate({
    required Directory stagedDirectory,
    required Future<void> Function() verifyInstalled,
  }) async {
    await recoverIfNeeded();
    await supportDirectory.create(recursive: true);
    final rollback = Directory(
      '${supportDirectory.path}${Platform.pathSeparator}$_rollbackName',
    );
    if (await rollback.exists()) {
      throw StateError('Restore rollback directory already exists.');
    }
    await rollback.create();

    const names = ['personal-vault.pvault', 'personal-vault.db', 'documents'];
    final targets = <Map<String, Object>>[];
    for (final name in names) {
      final active = _child(supportDirectory, name);
      final existed = await _exists(active);
      targets.add({'name': name, 'existed': existed});
      if (existed) {
        await _copyEntity(active, _child(rollback, name));
      }
    }

    final journal = File(
      '${supportDirectory.path}${Platform.pathSeparator}$_journalName',
    );
    await journal.writeAsString(
      jsonEncode({'version': 1, 'targets': targets}),
      flush: true,
    );

    try {
      for (final name in names) {
        final stagedName = switch (name) {
          'personal-vault.pvault' => 'personal-vault.pvault',
          'personal-vault.db' => 'vault.db.enc',
          _ => 'documents',
        };
        final source = _child(stagedDirectory, stagedName);
        if (!await _exists(source)) {
          if (name == 'documents') {
            await Directory(source.path).create(recursive: true);
          } else {
            throw StateError('Staged restore is missing $stagedName.');
          }
        }
        final active = _child(supportDirectory, name);
        await _delete(active);
        await _copyEntity(source, active);
      }
      await verifyInstalled();
      await _delete(rollback);
      await journal.delete();
    } catch (_) {
      await recoverIfNeeded();
      rethrow;
    }
  }

  static FileSystemEntity _child(Directory parent, String name) =>
      name == 'documents'
          ? Directory('${parent.path}${Platform.pathSeparator}$name')
          : File('${parent.path}${Platform.pathSeparator}$name');

  static Future<bool> _exists(FileSystemEntity entity) async =>
      await FileSystemEntity.type(entity.path, followLinks: false) !=
      FileSystemEntityType.notFound;

  static Future<void> _delete(FileSystemEntity entity) async {
    if (!await _exists(entity)) {
      return;
    }
    if (entity is Directory) {
      await entity.delete(recursive: true);
    } else {
      await entity.delete();
    }
  }

  static Future<void> _copyEntity(
    FileSystemEntity source,
    FileSystemEntity target,
  ) async {
    if (source is File && target is File) {
      await target.parent.create(recursive: true);
      await source.copy(target.path);
      return;
    }
    if (source is Directory && target is Directory) {
      await target.create(recursive: true);
      await for (final item in source.list(followLinks: false)) {
        // Directory URIs commonly end in a trailing separator, making the
        // final URI path segment empty (notably on Windows). Derive the
        // filesystem basename instead so nested directories are preserved.
        final name = _basename(item.path);
        if (item is File) {
          await item.copy('${target.path}${Platform.pathSeparator}$name');
        } else if (item is Directory) {
          await _copyEntity(
            item,
            Directory('${target.path}${Platform.pathSeparator}$name'),
          );
        } else {
          throw FileSystemException(
            'Unsupported item in restore directory.',
            item.path,
          );
        }
      }
      return;
    }
    throw StateError('Restore path type mismatch.');
  }

  static String _basename(String path) {
    final parts = path.split(RegExp(r'[\\/]')).where((part) => part.isNotEmpty);
    if (parts.isEmpty) {
      throw FileSystemException('Unable to determine filesystem entry name.', path);
    }
    return parts.last;
  }
}
