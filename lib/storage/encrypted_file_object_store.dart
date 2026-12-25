import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../documents/document_models.dart';
import '../documents/document_ports.dart';

/// Ciphertext-only filesystem object store for local development and integration.
/// It stores no titles, filenames, MIME types, tags, plaintext hashes or keys.
/// This adapter is not a substitute for SQLCipher metadata persistence.
class EncryptedFileObjectStore implements EncryptedDocumentObjectStore {
  EncryptedFileObjectStore({
    required Directory root,
    this.maxObjectBytes = 100 * 1024 * 1024,
  }) : _root = root;

  final Directory _root;
  final int maxObjectBytes;
  static const List<int> _magic = [0x50, 0x56, 0x4f, 0x42]; // PVOB
  static const int _formatVersion = 1;

  Future<Directory> _objectsDirectory() async {
    if (maxObjectBytes < 1) throw StateError('Invalid object size limit.');
    await _root.create(recursive: true);
    final rootPath = await _root.resolveSymbolicLinks();
    final objects = Directory('$rootPath${Platform.pathSeparator}objects');
    await objects.create(recursive: true);
    if (await FileSystemEntity.type(objects.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw FileSystemException(
        'Object directory is not a real directory.',
        objects.path,
      );
    }
    return objects;
  }

  @override
  Future<void> put(EncryptedDocumentObject object) async {
    _validateId(object.objectId);
    _validateObject(object);
    final directory = await _objectsDirectory();
    final target = File(
      '${directory.path}${Platform.pathSeparator}${object.objectId}.pvo',
    );
    if (await FileSystemEntity.type(target.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw StateError(
        'Encrypted objects are immutable; object already exists.',
      );
    }
    final bytes = _encode(object);
    final temp = File('${target.path}.${_randomSuffix()}.tmp');
    try {
      await temp.writeAsBytes(bytes, flush: true);
      // Recheck immediately before rename. The directory is app-private; this
      // is a defense-in-depth check, not a cross-process locking primitive.
      if (await FileSystemEntity.type(target.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        throw StateError('Object identifier collision.');
      }
      await temp.rename(target.path);
    } finally {
      if (await temp.exists()) await temp.delete();
    }
  }

  /// Returns every stored encrypted object in deterministic ID order. Any
  /// unexpected entry causes failure rather than producing an incomplete backup.
  Future<List<EncryptedDocumentObject>> listAll() async {
    final directory = await _objectsDirectory();
    final objects = <EncryptedDocumentObject>[];
    await for (final entity in directory.list(followLinks: false)) {
      if (entity is! File || !entity.path.endsWith('.pvo')) {
        throw FileSystemException('Unexpected entry in encrypted object store.', entity.path);
      }
      final name = entity.uri.pathSegments.last;
      final id = name.substring(0, name.length - 4);
      _validateId(id);
      final object = await get(id);
      if (object == null) {
        throw FileSystemException('Encrypted object disappeared during backup.', entity.path);
      }
      objects.add(object);
    }
    objects.sort((a, b) => a.objectId.compareTo(b.objectId));
    return List.unmodifiable(objects);
  }

  @override
  Future<EncryptedDocumentObject?> get(String objectId) async {
    _validateId(objectId);
    final directory = await _objectsDirectory();
    final file = File(
      '${directory.path}${Platform.pathSeparator}$objectId.pvo',
    );
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) return null;
    if (type != FileSystemEntityType.file) {
      throw FileSystemException(
        'Object path is not a regular file.',
        file.path,
      );
    }
    final length = await file.length();
    if (length > maxObjectBytes + 64) {
      throw const FormatException('Encrypted object exceeds size limit.');
    }
    return _decode(await file.readAsBytes(), expectedId: objectId);
  }

  @override
  Future<void> delete(String objectId) async {
    _validateId(objectId);
    final directory = await _objectsDirectory();
    final file = File(
      '${directory.path}${Platform.pathSeparator}$objectId.pvo',
    );
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) return;
    if (type != FileSystemEntityType.file) {
      throw FileSystemException(
        'Object path is not a regular file.',
        file.path,
      );
    }
    // Filesystem unlink is not guaranteed secure erasure (SSD, snapshots, backups).
    await file.delete();
  }

  Uint8List _encode(EncryptedDocumentObject object) {
    final header = ByteData(4 + 1 + 4 + 4 + 1 + 1);
    var offset = 0;
    for (final b in _magic) {
      header.setUint8(offset++, b);
    }
    header.setUint8(offset++, _formatVersion);
    header.setUint32(offset, object.keyEpoch, Endian.big);
    offset += 4;
    header.setUint32(offset, object.ciphertext.length, Endian.big);
    offset += 4;
    header.setUint8(offset++, object.nonce.length);
    header.setUint8(offset, object.authTag.length);
    return Uint8List.fromList([
      ...header.buffer.asUint8List(),
      ...object.nonce,
      ...object.authTag,
      ...object.ciphertext,
    ]);
  }

  EncryptedDocumentObject _decode(
    Uint8List bytes, {
    required String expectedId,
  }) {
    const headerLength = 15;
    if (bytes.length < headerLength) {
      throw const FormatException('Truncated encrypted object.');
    }
    for (var i = 0; i < _magic.length; i++) {
      if (bytes[i] != _magic[i]) {
        throw const FormatException('Invalid object magic.');
      }
    }
    final data = ByteData.sublistView(bytes);
    if (data.getUint8(4) != _formatVersion) {
      throw const FormatException('Unsupported object format.');
    }
    final epoch = data.getUint32(5, Endian.big);
    final cipherLength = data.getUint32(9, Endian.big);
    final nonceLength = data.getUint8(13);
    final tagLength = data.getUint8(14);
    if (epoch < 1 ||
        nonceLength != 12 ||
        tagLength != 16 ||
        cipherLength > maxObjectBytes ||
        bytes.length != headerLength + nonceLength + tagLength + cipherLength) {
      throw const FormatException('Invalid encrypted object dimensions.');
    }
    var offset = headerLength;
    final nonce = Uint8List.fromList(
      bytes.sublist(offset, offset += nonceLength),
    );
    final tag = Uint8List.fromList(bytes.sublist(offset, offset += tagLength));
    final ciphertext = Uint8List.fromList(bytes.sublist(offset));
    return EncryptedDocumentObject(
      objectId: expectedId,
      keyEpoch: epoch,
      nonce: nonce,
      authTag: tag,
      ciphertext: ciphertext,
    );
  }

  void _validateObject(EncryptedDocumentObject object) {
    if (object.keyEpoch < 1 ||
        object.nonce.length != 12 ||
        object.authTag.length != 16 ||
        object.ciphertext.isEmpty ||
        object.ciphertext.length > maxObjectBytes) {
      throw ArgumentError('Invalid encrypted document object.');
    }
  }

  void _validateId(String id) {
    if (!RegExp(r'^[A-Za-z0-9_-]{16,128}$').hasMatch(id)) {
      throw ArgumentError('Object ID must be an opaque random identifier.');
    }
  }

  String _randomSuffix() {
    final random = Random.secure();
    return List<int>.generate(
      16,
      (_) => random.nextInt(256),
    ).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }
}
